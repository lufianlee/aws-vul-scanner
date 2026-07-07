"""Build the typed infrastructure graph from collected resources.

Produces principal, compute, and data-sink nodes, then the *structural* edges
that are independent of any specific attack technique:

* ``MEMBER_OF``  user -> group
* ``CAN_ASSUME`` principal -> role (trust policy + identity permission)
* ``TRUSTS``     role -> external principal (cross-account / public trust)
* ``RUNS_AS``    instance/function -> role (instance profile / function role)

Technique-specific edges (privilege escalation, network reachability, data
access) are layered on afterward by the dedicated analyzer modules.
"""

from __future__ import annotations

from aws_vul_scanner.graph.iam_policy import parse_policy_document
from aws_vul_scanner.graph.model import Edge, EdgeKind, InfraGraph, Node, NodeKind
from aws_vul_scanner.graph.permissions import PermissionResolver, ResolvedPrincipal
from aws_vul_scanner.models import Resource


class GraphBuilder:
    def __init__(self, resources: list[Resource]) -> None:
        self._resources = resources
        self._graph = InfraGraph()
        self._principals: dict[str, ResolvedPrincipal] = {}
        self._role_by_name: dict[str, str] = {}  # role name -> arn
        self._group_arn_by_name: dict[str, str] = {}
        self._account_ids: set[str] = {r.account_id for r in resources if r.account_id}

    @property
    def account_ids(self) -> set[str]:
        return self._account_ids

    def build(self) -> InfraGraph:
        self._principals = PermissionResolver(self._resources).resolve()
        self._build_principal_nodes()
        self._build_data_and_compute_nodes()
        self._build_membership_edges()
        self._build_assume_and_trust_edges()
        self._build_runs_as_edges()
        return self._graph

    @property
    def principals(self) -> dict[str, ResolvedPrincipal]:
        return self._principals

    # ------------------------------------------------------------------
    # Nodes
    # ------------------------------------------------------------------
    def _build_principal_nodes(self) -> None:
        for arn, rp in self._principals.items():
            kind = {
                "user": NodeKind.USER,
                "role": NodeKind.ROLE,
                "group": NodeKind.GROUP,
            }[rp.kind]
            node = Node(
                id=arn,
                kind=kind,
                name=rp.name,
                account_id=rp.account_id,
                attrs={
                    "perms": rp.permissions,
                    "is_admin": rp.permissions.is_admin(),
                    "unresolved_policies": rp.unresolved_policies,
                },
            )
            self._graph.add_node(node)
            if rp.kind == "role":
                self._role_by_name[rp.name] = arn
            elif rp.kind == "group":
                self._group_arn_by_name[rp.name] = arn

    def _build_data_and_compute_nodes(self) -> None:
        for r in self._resources:
            node = self._data_or_compute_node(r)
            if node is not None:
                self._graph.add_node(node)

    def _data_or_compute_node(self, r: Resource) -> Node | None:
        st = (r.service, r.resource_type)
        mapping = {
            ("ec2", "instance"): NodeKind.INSTANCE,
            ("lambda", "function"): NodeKind.FUNCTION,
            ("s3", "bucket"): NodeKind.BUCKET,
            ("secretsmanager", "secret"): NodeKind.SECRET,
            ("rds", "db_instance"): NodeKind.DATABASE,
            ("rds", "db_cluster"): NodeKind.DATABASE,
            ("dynamodb", "table"): NodeKind.TABLE,
            ("kms", "key"): NodeKind.KEY,
            ("sqs", "queue"): NodeKind.QUEUE,
            ("sns", "topic"): NodeKind.TOPIC,
        }
        kind = mapping.get(st)
        if kind is None:
            return None
        return Node(
            id=r.resource_id,
            kind=kind,
            name=r.resource_name,
            account_id=r.account_id,
            region=r.region,
            attrs={"config": r.configuration},
        )

    # ------------------------------------------------------------------
    # Membership
    # ------------------------------------------------------------------
    def _build_membership_edges(self) -> None:
        for arn, rp in self._principals.items():
            if rp.kind != "user":
                continue
            for gname in rp.group_names:
                garn = self._group_arn_by_name.get(gname)
                if garn:
                    self._graph.add_edge(
                        Edge(
                            src=arn,
                            dst=garn,
                            kind=EdgeKind.MEMBER_OF,
                            technique="iam:group-membership",
                            rationale=f"User is a member of group {gname}",
                        )
                    )

    # ------------------------------------------------------------------
    # Assume-role & trust
    # ------------------------------------------------------------------
    def _build_assume_and_trust_edges(self) -> None:
        for r in self._resources:
            if not (r.service == "iam" and r.resource_type == "role"):
                continue
            role_arn = r.resource_id
            trust_doc = r.configuration.get("assume_role_policy_document", {})
            trust_stmts = parse_policy_document(trust_doc)
            trusted_principals: set[str] = set()
            conditional = False
            for st in trust_stmts:
                if not st.covers_action("sts:AssumeRole"):
                    continue
                conditional = conditional or st.has_conditions
                trusted_principals.update(st.principals)

            # Record which AWS service principals may assume the role so the
            # privesc PassRole detector can require a matching service trust.
            role_node = self._graph.get_node(role_arn)
            if role_node is not None:
                role_node.attrs["trusted_services"] = {
                    p for p in trusted_principals if p.endswith(".amazonaws.com")
                }

            self._link_trust(role_arn, trusted_principals, conditional)

    def _link_trust(
        self, role_arn: str, trusted: set[str], conditional: bool
    ) -> None:
        for principal in trusted:
            # Service principals (ec2.amazonaws.com etc.) are handled by
            # RUNS_AS wiring, not assume-role, so skip them here.
            if principal.endswith(".amazonaws.com"):
                continue
            if principal.startswith("NotPrincipal:"):
                self._add_external_trust(role_arn, principal, conditional, wildcard=True)
                continue
            if principal == "*":
                self._add_external_trust(role_arn, "*", conditional, wildcard=True)
                continue

            owner = self._account_of_arn(principal)
            is_internal = owner in self._account_ids if owner else False

            if is_internal:
                self._link_internal_assume(role_arn, principal, conditional)
            else:
                self._add_external_trust(role_arn, principal, conditional, wildcard=False)

    def _link_internal_assume(
        self, role_arn: str, principal: str, conditional: bool
    ) -> None:
        # Account-root principal ("arn:aws:iam::ACCT:root") delegates the
        # assume decision to identity policies: any principal in that account
        # with sts:AssumeRole on the role can assume it.
        if principal.endswith(":root"):
            for parn, rp in self._principals.items():
                if rp.permissions.allows("sts:AssumeRole", role_arn):
                    self._add_assume_edge(parn, role_arn, conditional, via="root-trust+identity")
            return

        # Explicit principal ARN in the trust policy: that principal can assume.
        if self._graph.has_node(principal):
            self._add_assume_edge(principal, role_arn, conditional, via="explicit-trust")
        else:
            # Trust names a same-account principal we didn't collect; still
            # record it if any collected principal has the identity permission.
            for parn, rp in self._principals.items():
                if parn == principal and rp.permissions.allows("sts:AssumeRole", role_arn):
                    self._add_assume_edge(parn, role_arn, conditional, via="explicit-trust")

    def _add_assume_edge(
        self, src_arn: str, role_arn: str, conditional: bool, via: str
    ) -> None:
        if src_arn == role_arn:
            return
        self._graph.add_edge(
            Edge(
                src=src_arn,
                dst=role_arn,
                kind=EdgeKind.CAN_ASSUME,
                technique="sts:AssumeRole",
                rationale=f"Principal may assume role ({via})",
                mitre="T1548",
                conditional=conditional,
            )
        )

    def _add_external_trust(
        self, role_arn: str, principal: str, conditional: bool, wildcard: bool
    ) -> None:
        ext_id = f"external:{principal}"
        label = "any AWS principal" if wildcard else principal
        self._graph.add_node(
            Node(
                id=ext_id,
                kind=NodeKind.EXTERNAL,
                name=label,
                attrs={"wildcard": wildcard, "principal": principal},
            )
        )
        # external principal -> role (external can assume in). Modeled as
        # CAN_ASSUME so path-finding can start from the external node.
        self._graph.add_edge(
            Edge(
                src=ext_id,
                dst=role_arn,
                kind=EdgeKind.CAN_ASSUME,
                technique="sts:AssumeRole",
                rationale=(
                    "Role trust policy allows an external/wildcard principal to "
                    "assume it" + (" without a Condition (confused-deputy risk)" if not conditional else "")
                ),
                mitre="T1199",
                conditional=conditional,
                attrs={"external": True, "wildcard": wildcard},
            )
        )
        # Also record the inbound trust direction for reporting.
        self._graph.add_edge(
            Edge(
                src=role_arn,
                dst=ext_id,
                kind=EdgeKind.TRUSTS,
                technique="trust-policy",
                rationale=f"Role trusts {label}",
                conditional=conditional,
            )
        )

    # ------------------------------------------------------------------
    # Runs-as (compute -> role)
    # ------------------------------------------------------------------
    def _build_runs_as_edges(self) -> None:
        for r in self._resources:
            if r.service == "ec2" and r.resource_type == "instance":
                self._link_instance_role(r)
            elif r.service == "lambda" and r.resource_type == "function":
                self._link_function_role(r)

    def _link_instance_role(self, r: Resource) -> None:
        profile = r.configuration.get("iam_instance_profile")
        if not profile:
            return
        profile_arn = profile.get("arn", "")
        # Instance-profile ARN -> role: the collector doesn't map profiles to
        # roles, but AWS overwhelmingly names the profile after its role, so
        # match on the trailing name and fall back to nothing if unknown.
        name = profile_arn.rsplit("/", 1)[-1] if profile_arn else ""
        role_arn = self._role_by_name.get(name)
        if role_arn:
            self._graph.add_edge(
                Edge(
                    src=r.resource_id,
                    dst=role_arn,
                    kind=EdgeKind.RUNS_AS,
                    technique="instance-profile",
                    rationale=f"EC2 instance runs with role {name}",
                    mitre="T1078.004",
                )
            )

    def _link_function_role(self, r: Resource) -> None:
        role_arn = r.configuration.get("role", "")
        if role_arn and self._graph.has_node(role_arn):
            self._graph.add_edge(
                Edge(
                    src=r.resource_id,
                    dst=role_arn,
                    kind=EdgeKind.RUNS_AS,
                    technique="lambda-execution-role",
                    rationale="Lambda function executes with its execution role",
                    mitre="T1078.004",
                )
            )

    # ------------------------------------------------------------------
    @staticmethod
    def _account_of_arn(arn: str) -> str | None:
        # arn:aws:iam::123456789012:user/x  ->  123456789012
        parts = arn.split(":")
        if len(parts) >= 5 and parts[4].isdigit():
            return parts[4]
        return None
