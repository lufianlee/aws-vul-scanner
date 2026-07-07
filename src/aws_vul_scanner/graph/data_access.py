"""Data-access analysis: which principals can read which data sinks.

Adds ``CAN_ACCESS_DATA`` edges from principals (users/roles) to data-store
nodes (S3 buckets, Secrets Manager secrets, DynamoDB tables, KMS keys, RDS via
IAM auth) when the principal's effective permissions allow a read/exfil action
on that specific resource ARN.  These edges are the terminal objective of
data-exfiltration attack chains.
"""

from __future__ import annotations

from aws_vul_scanner.graph.iam_policy import PermissionSet
from aws_vul_scanner.graph.model import (
    Edge,
    EdgeKind,
    InfraGraph,
    Node,
    NodeKind,
)

# Read/exfiltration actions per data-sink kind.  A principal that can perform
# any of these on the sink's ARN is treated as able to exfiltrate it.
_READ_ACTIONS: dict[NodeKind, list[str]] = {
    NodeKind.BUCKET: ["s3:GetObject", "s3:GetObject*", "s3:*"],
    NodeKind.SECRET: ["secretsmanager:GetSecretValue"],
    NodeKind.TABLE: ["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:BatchGetItem"],
    NodeKind.KEY: ["kms:Decrypt"],
    NodeKind.QUEUE: ["sqs:ReceiveMessage"],
    NodeKind.TOPIC: ["sns:Subscribe"],
    NodeKind.DATABASE: ["rds-db:connect", "rds-data:ExecuteStatement"],
}

# For S3 buckets the object ARN is bucket-arn + "/*"; evaluate both forms.
def _candidate_resource_arns(sink: Node) -> list[str]:
    if sink.kind is NodeKind.BUCKET:
        return [sink.id, sink.id + "/*"]
    return [sink.id]


class DataAccessAnalyzer:
    def __init__(self, graph: InfraGraph) -> None:
        self._graph = graph

    def analyze(self) -> None:
        sinks = [
            n
            for n in self._graph.nodes()
            if n.kind in _READ_ACTIONS
        ]
        principals = self._graph.nodes_of_kinds((NodeKind.USER, NodeKind.ROLE))
        for principal in principals:
            perms: PermissionSet | None = principal.attrs.get("perms")
            if perms is None:
                continue
            for sink in sinks:
                self._maybe_link(principal, perms, sink)

    def _maybe_link(self, principal: Node, perms: PermissionSet, sink: Node) -> None:
        actions = _READ_ACTIONS[sink.kind]
        arns = _candidate_resource_arns(sink)
        matched_action = None
        for action in actions:
            if any(perms.allows(action, arn) for arn in arns):
                matched_action = action
                break
        if matched_action is None:
            return
        self._graph.add_edge(
            Edge(
                src=principal.id,
                dst=sink.id,
                kind=EdgeKind.CAN_ACCESS_DATA,
                technique=matched_action,
                rationale=(
                    f"Principal is permitted {matched_action} on {sink.name or sink.id}"
                ),
                mitre="T1530" if sink.kind is NodeKind.BUCKET else "T1552",
                attrs={"sink_kind": sink.kind.value},
            )
        )
