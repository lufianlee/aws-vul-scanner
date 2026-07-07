"""Typed in-memory graph of an AWS environment.

Nodes are principals (users/roles/groups), compute (instances/functions),
data stores (buckets/secrets/databases/tables/keys), and network constructs.
Edges are directed and typed (assume-role, run-as, privilege-escalation,
network-reachable, data-access, trust).  The graph is a plain adjacency
structure -- no third-party graph library -- so it stays dependency-free and
trivially serializable for evidence output.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Iterable


class NodeKind(str, Enum):
    # Principals
    USER = "user"
    ROLE = "role"
    GROUP = "group"
    EXTERNAL = "external"  # a principal outside the analyzed account(s)
    # Compute (can carry a role and be a pivot)
    INSTANCE = "instance"
    FUNCTION = "function"
    # Data sinks
    BUCKET = "bucket"
    SECRET = "secret"
    DATABASE = "database"
    TABLE = "table"
    KEY = "key"
    QUEUE = "queue"
    TOPIC = "topic"
    # Network / entry
    INTERNET = "internet"


class EdgeKind(str, Enum):
    MEMBER_OF = "member_of"          # user -> group
    CAN_ASSUME = "can_assume"        # principal -> role (sts:AssumeRole permitted)
    RUNS_AS = "runs_as"              # compute -> role (instance profile / fn role)
    CAN_PRIVESC = "can_privesc"      # principal -> role/principal via IAM technique
    NETWORK_REACHABLE = "network_reachable"  # internet/compute -> compute (ports open)
    CAN_ACCESS_DATA = "can_access_data"      # principal -> data sink (read/write)
    TRUSTS = "trusts"                # role -> principal it trusts (external in-bound)
    EXPOSES = "exposes"              # internet -> data sink (public bucket, etc.)


# Terminal node kinds that represent an attacker objective (data theft).
DATA_SINK_KINDS: frozenset[NodeKind] = frozenset(
    {
        NodeKind.BUCKET,
        NodeKind.SECRET,
        NodeKind.DATABASE,
        NodeKind.TABLE,
        NodeKind.KEY,
        NodeKind.QUEUE,
        NodeKind.TOPIC,
    }
)

# Node kinds that can be assigned an IAM role and therefore act as a pivot.
COMPUTE_KINDS: frozenset[NodeKind] = frozenset({NodeKind.INSTANCE, NodeKind.FUNCTION})

PRINCIPAL_KINDS: frozenset[NodeKind] = frozenset(
    {NodeKind.USER, NodeKind.ROLE, NodeKind.GROUP, NodeKind.EXTERNAL}
)


@dataclass
class Node:
    id: str  # canonical id: ARN when available, else a synthetic id
    kind: NodeKind
    name: str = ""
    account_id: str = ""
    region: str = ""
    # Free-form attributes (admin flag, public flag, permission set handle, etc.)
    attrs: dict[str, Any] = field(default_factory=dict)

    @property
    def is_admin(self) -> bool:
        return bool(self.attrs.get("is_admin"))

    @property
    def is_public(self) -> bool:
        return bool(self.attrs.get("is_public"))


@dataclass
class Edge:
    src: str
    dst: str
    kind: EdgeKind
    # Short technique / mechanism label, e.g. "iam:CreatePolicyVersion".
    technique: str = ""
    # One-line human explanation used verbatim in chain step descriptions.
    rationale: str = ""
    # MITRE ATT&CK technique id for this hop, if applicable.
    mitre: str = ""
    # Whether the underlying grant is condition-gated (lowers confidence).
    conditional: bool = False
    attrs: dict[str, Any] = field(default_factory=dict)

    def key(self) -> tuple[str, str, str, str]:
        return (self.src, self.dst, self.kind.value, self.technique)


class InfraGraph:
    """Directed multigraph of an AWS environment."""

    def __init__(self) -> None:
        self._nodes: dict[str, Node] = {}
        self._out: dict[str, list[Edge]] = defaultdict(list)
        self._in: dict[str, list[Edge]] = defaultdict(list)
        self._edge_keys: set[tuple[str, str, str, str]] = set()

    # ---- nodes -------------------------------------------------------
    def add_node(self, node: Node) -> Node:
        existing = self._nodes.get(node.id)
        if existing is None:
            self._nodes[node.id] = node
            return node
        # Merge attrs on repeat inserts (idempotent, last-writer-wins on scalars).
        existing.attrs.update(node.attrs)
        if node.name and not existing.name:
            existing.name = node.name
        return existing

    def get_node(self, node_id: str) -> Node | None:
        return self._nodes.get(node_id)

    def has_node(self, node_id: str) -> bool:
        return node_id in self._nodes

    def nodes(self, kind: NodeKind | None = None) -> list[Node]:
        if kind is None:
            return list(self._nodes.values())
        return [n for n in self._nodes.values() if n.kind is kind]

    def nodes_of_kinds(self, kinds: Iterable[NodeKind]) -> list[Node]:
        kinds = frozenset(kinds)
        return [n for n in self._nodes.values() if n.kind in kinds]

    # ---- edges -------------------------------------------------------
    def add_edge(self, edge: Edge) -> bool:
        """Add an edge; returns False if an identical edge already exists.

        Endpoints must already be present as nodes; edges to unknown nodes are
        dropped (returns False) so a dangling reference never crashes traversal.
        """
        if edge.src not in self._nodes or edge.dst not in self._nodes:
            return False
        k = edge.key()
        if k in self._edge_keys:
            return False
        self._edge_keys.add(k)
        self._out[edge.src].append(edge)
        self._in[edge.dst].append(edge)
        return True

    def out_edges(self, node_id: str, kind: EdgeKind | None = None) -> list[Edge]:
        edges = self._out.get(node_id, [])
        if kind is None:
            return list(edges)
        return [e for e in edges if e.kind is kind]

    def in_edges(self, node_id: str, kind: EdgeKind | None = None) -> list[Edge]:
        edges = self._in.get(node_id, [])
        if kind is None:
            return list(edges)
        return [e for e in edges if e.kind is kind]

    def all_edges(self) -> list[Edge]:
        return [e for edges in self._out.values() for e in edges]

    # ---- summary -----------------------------------------------------
    def stats(self) -> dict[str, int]:
        by_kind: dict[str, int] = defaultdict(int)
        for n in self._nodes.values():
            by_kind[n.kind.value] += 1
        return {
            "nodes": len(self._nodes),
            "edges": len(self._edge_keys),
            **{f"node_{k}": v for k, v in by_kind.items()},
        }
