"""Traverse the enriched graph into concrete, provable attack chains.

Search starts from *untrusted* entry points (the internet, external/wildcard
trust principals) and from *identity* entry points (each non-admin IAM user,
modeling a single compromised credential).  It walks capability edges until it
reaches an objective:

* an administrator-equivalent principal  -> ``privilege_escalation``
* a data sink the current principal can read, or a publicly exposed sink
  -> ``data_exfiltration``

Every hop is backed by a real configuration fact (an edge), so the resulting
:class:`AttackChain` objects are grounded rather than inferred.  Paths are
deduplicated by (entry point, objective node) keeping the shortest, and ranked
by severity then length.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

from aws_vul_scanner.graph.model import (
    DATA_SINK_KINDS,
    Edge,
    EdgeKind,
    InfraGraph,
    Node,
    NodeKind,
)
from aws_vul_scanner.models import AttackChain, AttackStep, SeverityLevel

_MAX_DEPTH = 8

# Edge kinds that are traversable as attacker "capabilities".
_TRAVERSABLE = frozenset(
    {
        EdgeKind.NETWORK_REACHABLE,
        EdgeKind.EXPOSES,
        EdgeKind.RUNS_AS,
        EdgeKind.CAN_ASSUME,
        EdgeKind.CAN_PRIVESC,
        EdgeKind.MEMBER_OF,
        EdgeKind.CAN_ACCESS_DATA,
    }
)

# Data sinks holding credentials/PII are treated as higher value.
_HIGH_VALUE_SINKS = frozenset({NodeKind.SECRET, NodeKind.DATABASE, NodeKind.KEY})


@dataclass
class _Path:
    edges: list[Edge]
    nodes: list[str]  # node ids, includes source at [0]

    @property
    def terminal(self) -> str:
        return self.nodes[-1]

    @property
    def conditional_hops(self) -> int:
        return sum(1 for e in self.edges if e.conditional)


class PathFinder:
    def __init__(self, graph: InfraGraph, account_ids: set[str] | None = None) -> None:
        self._graph = graph
        self._account_ids = account_ids or set()

    # ------------------------------------------------------------------
    def find_chains(self) -> list[AttackChain]:
        raw: dict[tuple[str, str], tuple[_Path, str]] = {}

        for source in self._untrusted_sources():
            self._search(source, untrusted=True, sink=raw)
        for source in self._identity_sources():
            self._search(source, untrusted=False, sink=raw)

        chains = [
            self._to_chain(
                path,
                objective,
                untrusted=path.nodes[0].startswith(("internet:", "external:")),
            )
            for (path, objective) in raw.values()
        ]
        chains.extend(self._self_privesc_chains())
        chains.sort(key=lambda c: (_SEVERITY_ORDER[c.severity], len(c.steps)))
        return chains

    def _self_privesc_chains(self) -> list[AttackChain]:
        """In-place escalation: a non-admin user that can grant itself admin.

        This has zero traversal hops (source == objective), so it is emitted
        directly from the ``privesc_to_admin`` technique the analyzer recorded.
        """
        chains: list[AttackChain] = []
        for user in self._graph.nodes(NodeKind.USER):
            if user.is_admin:
                continue
            techs = user.attrs.get("privesc_to_admin")
            if not techs:
                continue
            first = techs[0]
            step = AttackStep(
                order=1,
                resource_id=user.id,
                service="iam",
                action=EdgeKind.CAN_PRIVESC.value,
                description=first["rationale"],
                technique=first["technique"],
                permission=first["technique"],
                mitre=first.get("mitre"),
            )
            chains.append(
                AttackChain(
                    account_id=user.account_id,
                    title=f"{user.name or user.id} → administrator (in-place IAM privilege escalation)",
                    description=(
                        f"IAM user {user.name or user.id} holds permissions that let it "
                        f"grant itself administrator-equivalent access without assuming "
                        f"another role. Techniques: "
                        f"{', '.join(t['technique'] for t in techs)}."
                    ),
                    severity=SeverityLevel.HIGH,
                    steps=[step],
                    affected_resources=[user.id],
                    mitigation=self._mitigation("privilege_escalation"),
                    source="deterministic",
                    confidence=0.9,
                    fingerprint=self._fingerprint(_Path(edges=[], nodes=[user.id])),
                    entry_point=user.name or user.id,
                    objective="privilege_escalation",
                    mitre_techniques=sorted({t.get("mitre", "") for t in techs if t.get("mitre")}),
                    blast_radius=[
                        f"arn:aws:iam::{user.account_id or 'account'}:root (full administrative control)"
                    ],
                )
            )
        return chains

    # ------------------------------------------------------------------
    def _untrusted_sources(self) -> list[Node]:
        return self._graph.nodes_of_kinds((NodeKind.INTERNET, NodeKind.EXTERNAL))

    def _identity_sources(self) -> list[Node]:
        # Every non-admin user is a plausible single-credential compromise.
        return [n for n in self._graph.nodes(NodeKind.USER) if not n.is_admin]

    # ------------------------------------------------------------------
    def _search(
        self,
        source: Node,
        untrusted: bool,
        sink: dict[tuple[str, str], tuple[_Path, str]],
    ) -> None:
        start = _Path(edges=[], nodes=[source.id])
        stack: list[_Path] = [start]

        while stack:
            path = stack.pop()
            current_id = path.terminal
            current = self._graph.get_node(current_id)
            if current is None:
                continue

            # Objective check (not on the source node itself).
            if len(path.nodes) > 1:
                objective = self._objective_at(current, path.edges[-1])
                if objective is not None:
                    self._record(sink, source, path, objective)
                    # Reaching admin is terminal; data sinks are terminal too.
                    continue

            if len(path.edges) >= _MAX_DEPTH:
                continue

            for edge in self._graph.out_edges(current_id):
                if edge.kind not in _TRAVERSABLE:
                    continue
                if edge.dst in path.nodes:  # no cycles
                    continue
                stack.append(
                    _Path(edges=path.edges + [edge], nodes=path.nodes + [edge.dst])
                )

    def _objective_at(self, node: Node, incoming: Edge) -> str | None:
        # Admin objective: current principal is (or can become) admin.
        if node.kind in (NodeKind.USER, NodeKind.ROLE, NodeKind.GROUP):
            if node.is_admin or node.attrs.get("can_admin"):
                return "privilege_escalation"
        # Admin objective via the incoming privesc edge itself: a role-takeover
        # edge grants admin on its target even if the target is not admin today.
        if incoming.kind is EdgeKind.CAN_PRIVESC and incoming.attrs.get(
            "grants_admin_on_target"
        ):
            return "privilege_escalation"
        # Data objective: we arrived at a data sink.
        if node.kind in DATA_SINK_KINDS:
            return "data_exfiltration"
        return None

    def _record(
        self,
        sink: dict[tuple[str, str], tuple[_Path, str]],
        source: Node,
        path: _Path,
        objective: str,
    ) -> None:
        key = (source.id, path.terminal)
        existing = sink.get(key)
        if existing is None or len(path.edges) < len(existing[0].edges):
            sink[key] = (path, objective)

    # ------------------------------------------------------------------
    def _to_chain(self, path: _Path, objective: str, untrusted: bool) -> AttackChain:
        steps: list[AttackStep] = []
        for i, edge in enumerate(path.edges, start=1):
            dst = self._graph.get_node(edge.dst)
            steps.append(
                AttackStep(
                    order=i,
                    resource_id=edge.dst,
                    service=self._service_of(dst),
                    action=edge.kind.value,
                    description=edge.rationale,
                    technique=edge.technique,
                    permission=edge.technique,
                    mitre=edge.mitre or None,
                )
            )

        terminal = self._graph.get_node(path.terminal)
        source = self._graph.get_node(path.nodes[0])
        account_id = self._chain_account(path)
        severity = self._severity(objective, untrusted, terminal, path)
        confidence = max(0.5, 1.0 - 0.1 * path.conditional_hops)
        mitre = sorted({e.mitre for e in path.edges if e.mitre})

        title = self._title(source, terminal, objective)
        blast = self._blast_radius(terminal, objective)

        return AttackChain(
            account_id=account_id,
            title=title,
            description=self._description(path, objective),
            severity=severity,
            steps=steps,
            affected_resources=list(dict.fromkeys(path.nodes[1:])),
            mitigation=self._mitigation(objective),
            source="deterministic",
            confidence=round(confidence, 2),
            fingerprint=self._fingerprint(path),
            entry_point=source.name or source.id if source else path.nodes[0],
            objective=objective,
            mitre_techniques=mitre,
            blast_radius=blast,
        )

    # ------------------------------------------------------------------
    @staticmethod
    def _service_of(node: Node | None) -> str:
        if node is None:
            return ""
        return {
            NodeKind.USER: "iam",
            NodeKind.ROLE: "iam",
            NodeKind.GROUP: "iam",
            NodeKind.INSTANCE: "ec2",
            NodeKind.FUNCTION: "lambda",
            NodeKind.BUCKET: "s3",
            NodeKind.SECRET: "secretsmanager",
            NodeKind.DATABASE: "rds",
            NodeKind.TABLE: "dynamodb",
            NodeKind.KEY: "kms",
            NodeKind.QUEUE: "sqs",
            NodeKind.TOPIC: "sns",
        }.get(node.kind, "")

    def _chain_account(self, path: _Path) -> str:
        for nid in path.nodes:
            node = self._graph.get_node(nid)
            if node and node.account_id:
                return node.account_id
        return next(iter(self._account_ids), "")

    def _severity(
        self, objective: str, untrusted: bool, terminal: Node | None, path: _Path
    ) -> SeverityLevel:
        if objective == "privilege_escalation":
            return SeverityLevel.CRITICAL if untrusted else SeverityLevel.HIGH
        # data_exfiltration
        high_value = terminal is not None and terminal.kind in _HIGH_VALUE_SINKS
        if untrusted:
            return SeverityLevel.CRITICAL if high_value else SeverityLevel.HIGH
        return SeverityLevel.HIGH if high_value else SeverityLevel.MEDIUM

    @staticmethod
    def _title(source: Node | None, terminal: Node | None, objective: str) -> str:
        src = "Internet" if source and source.kind is NodeKind.INTERNET else (
            source.name or source.id if source else "Attacker"
        )
        dst = terminal.name or terminal.id if terminal else "target"
        if objective == "privilege_escalation":
            return f"{src} → administrator via {dst}"
        return f"{src} → data exfiltration from {dst}"

    def _description(self, path: _Path, objective: str) -> str:
        hop_summ = " → ".join(
            (self._graph.get_node(nid).name or nid) if self._graph.get_node(nid) else nid
            for nid in path.nodes
        )
        goal = (
            "gaining administrator-equivalent privileges"
            if objective == "privilege_escalation"
            else "reading sensitive data"
        )
        cond = ""
        if path.conditional_hops:
            cond = (
                f" {path.conditional_hops} hop(s) depend on IAM Conditions that were "
                "not fully evaluated; validate before relying on this path."
            )
        return (
            f"A {len(path.edges)}-step attack path ({hop_summ}) results in {goal}. "
            f"Each hop is backed by collected configuration." + cond
        )

    @staticmethod
    def _blast_radius(terminal: Node | None, objective: str) -> list[str]:
        if terminal is None:
            return []
        if objective == "privilege_escalation":
            acct = terminal.account_id or "account"
            return [f"arn:aws:iam::{acct}:root (full administrative control)"]
        return [terminal.id]

    @staticmethod
    def _mitigation(objective: str) -> str:
        if objective == "privilege_escalation":
            return (
                "Remove privilege-escalation-enabling IAM actions (iam:PassRole, "
                "iam:Attach*/Put*Policy, iam:CreatePolicyVersion, "
                "iam:UpdateAssumeRolePolicy) from non-admin principals or scope them "
                "tightly; enforce permission boundaries."
            )
        return (
            "Restrict the data-read permission on this resource to only the "
            "principals that require it; require IMDSv2, remove public exposure, and "
            "add resource-level Conditions."
        )

    @staticmethod
    def _fingerprint(path: _Path) -> str:
        joined = "|".join(path.nodes)
        return hashlib.sha256(joined.encode("utf-8")).hexdigest()[:16]


_SEVERITY_ORDER = {
    SeverityLevel.CRITICAL: 0,
    SeverityLevel.HIGH: 1,
    SeverityLevel.MEDIUM: 2,
    SeverityLevel.LOW: 3,
    SeverityLevel.INFO: 4,
}
