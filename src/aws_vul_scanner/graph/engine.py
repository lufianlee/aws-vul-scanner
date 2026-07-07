"""Deterministic attack-path engine orchestrator.

Pipeline (pure, offline, no AWS/LLM calls):

1. :class:`GraphBuilder`      -- nodes + structural edges (membership, assume,
   trust, runs-as) and per-principal effective permissions.
2. :class:`PrivescAnalyzer`   -- IAM privilege-escalation edges / admin flags.
3. :class:`NetworkAnalyzer`   -- internet-exposure edges.
4. :class:`DataAccessAnalyzer`-- principal -> data-sink read edges.
5. :class:`PathFinder`        -- traverse to provable multi-step attack chains.

The result is a list of :class:`AttackChain` with ``source="deterministic"``,
ready to be merged with LLM-produced chains and reported.
"""

from __future__ import annotations

import structlog

from aws_vul_scanner.graph.builder import GraphBuilder
from aws_vul_scanner.graph.data_access import DataAccessAnalyzer
from aws_vul_scanner.graph.model import InfraGraph
from aws_vul_scanner.graph.network import NetworkAnalyzer
from aws_vul_scanner.graph.paths import PathFinder
from aws_vul_scanner.graph.privesc import PrivescAnalyzer
from aws_vul_scanner.models import AttackChain, Resource

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class AttackPathEngine:
    """Build the graph and enumerate deterministic attack chains."""

    def __init__(self) -> None:
        self._graph: InfraGraph | None = None
        self._account_ids: set[str] = set()

    @property
    def graph(self) -> InfraGraph | None:
        return self._graph

    def build_graph(self, resources: list[Resource]) -> InfraGraph:
        builder = GraphBuilder(resources)
        graph = builder.build()
        self._account_ids = builder.account_ids

        PrivescAnalyzer(graph).analyze()
        NetworkAnalyzer(graph, resources).analyze()
        DataAccessAnalyzer(graph).analyze()

        self._graph = graph
        logger.info("attack_graph_built", **graph.stats())
        return graph

    def analyze(self, resources: list[Resource]) -> list[AttackChain]:
        if not resources:
            return []
        graph = self.build_graph(resources)
        chains = PathFinder(graph, self._account_ids).find_chains()
        logger.info(
            "deterministic_chains_found",
            chains=len(chains),
            critical=sum(1 for c in chains if c.severity.value == "CRITICAL"),
        )
        return chains
