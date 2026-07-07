"""IAM privilege-escalation technique detection.

Encodes the well-known AWS privilege-escalation primitives (the Rhino Security
Labs / PMapper catalog) as deterministic predicates over a principal's
effective permission set.  Detected techniques either:

* mark a principal as able to reach administrator-equivalent access
  (``can_admin`` node attribute), or
* create a ``CAN_PRIVESC`` edge to a specific role the principal can take over
  or pass, so path-finding can continue through it.

Every technique carries a MITRE ATT&CK id and a human rationale that flows
straight into the attack-chain step description.
"""

from __future__ import annotations

from dataclasses import dataclass

from aws_vul_scanner.graph.iam_policy import PermissionSet
from aws_vul_scanner.graph.model import (
    Edge,
    EdgeKind,
    InfraGraph,
    Node,
    NodeKind,
)


@dataclass(frozen=True)
class SelfAdminTechnique:
    """A technique that grants administrator-equivalent access to *self*."""

    id: str
    actions: tuple[str, ...]
    require_all: bool
    mitre: str
    description: str


# Techniques where holding the action(s) lets the principal grant themselves
# (or an identity they control) full administrator access.
SELF_ADMIN_TECHNIQUES: tuple[SelfAdminTechnique, ...] = (
    SelfAdminTechnique(
        "CreatePolicyVersion", ("iam:CreatePolicyVersion",), True, "T1548",
        "iam:CreatePolicyVersion lets the principal publish an admin version of a managed policy attached to it",
    ),
    SelfAdminTechnique(
        "SetDefaultPolicyVersion", ("iam:SetDefaultPolicyVersion",), True, "T1548",
        "iam:SetDefaultPolicyVersion lets the principal roll a managed policy back to a more-privileged version",
    ),
    SelfAdminTechnique(
        "AttachUserPolicy", ("iam:AttachUserPolicy",), True, "T1098",
        "iam:AttachUserPolicy lets the principal attach AdministratorAccess to a user it controls",
    ),
    SelfAdminTechnique(
        "AttachGroupPolicy", ("iam:AttachGroupPolicy",), True, "T1098",
        "iam:AttachGroupPolicy lets the principal attach AdministratorAccess to its own group",
    ),
    SelfAdminTechnique(
        "PutUserPolicy", ("iam:PutUserPolicy",), True, "T1098",
        "iam:PutUserPolicy lets the principal inline an admin policy onto a user it controls",
    ),
    SelfAdminTechnique(
        "PutGroupPolicy", ("iam:PutGroupPolicy",), True, "T1098",
        "iam:PutGroupPolicy lets the principal inline an admin policy onto its own group",
    ),
    SelfAdminTechnique(
        "CreateAccessKey", ("iam:CreateAccessKey",), True, "T1098.001",
        "iam:CreateAccessKey on other users lets the principal mint credentials for an administrator",
    ),
    SelfAdminTechnique(
        "CreateLoginProfile", ("iam:CreateLoginProfile",), True, "T1098",
        "iam:CreateLoginProfile lets the principal set a console password on an administrator user",
    ),
    SelfAdminTechnique(
        "UpdateLoginProfile", ("iam:UpdateLoginProfile",), True, "T1098",
        "iam:UpdateLoginProfile lets the principal reset an administrator's console password",
    ),
    SelfAdminTechnique(
        "AddUserToGroup", ("iam:AddUserToGroup",), True, "T1098",
        "iam:AddUserToGroup lets the principal add itself to a privileged group",
    ),
    SelfAdminTechnique(
        "AttachUserPolicyViaGroupCreate", ("iam:CreateGroup", "iam:AttachGroupPolicy", "iam:AddUserToGroup"), True, "T1098",
        "The principal can create an admin group, attach AdministratorAccess, and join it",
    ),
)


# PassRole-based techniques: iam:PassRole plus a service that will run code as
# the passed role.  These let the principal borrow the privileges of *any role
# it is allowed to pass* to that service.
@dataclass(frozen=True)
class PassRoleTechnique:
    id: str
    actions: tuple[str, ...]  # required alongside iam:PassRole
    # Service principal the target role must trust for the pass to succeed.
    service_principal: str
    mitre: str
    description: str


PASSROLE_TECHNIQUES: tuple[PassRoleTechnique, ...] = (
    PassRoleTechnique("PassRoleToEC2", ("ec2:RunInstances",), "ec2.amazonaws.com", "T1078.004",
                      "iam:PassRole + ec2:RunInstances lets the principal launch an instance that assumes the passed role"),
    PassRoleTechnique("PassRoleToLambda", ("lambda:CreateFunction", "lambda:InvokeFunction"), "lambda.amazonaws.com", "T1078.004",
                      "iam:PassRole + lambda:CreateFunction/InvokeFunction lets the principal run code as the passed role"),
    PassRoleTechnique("PassRoleToECS", ("ecs:RunTask",), "ecs-tasks.amazonaws.com", "T1078.004",
                      "iam:PassRole + ecs:RunTask lets the principal run a task that assumes the passed role"),
    PassRoleTechnique("PassRoleToCloudFormation", ("cloudformation:CreateStack",), "cloudformation.amazonaws.com", "T1078.004",
                      "iam:PassRole + cloudformation:CreateStack lets the principal deploy a stack running as the passed role"),
    PassRoleTechnique("PassRoleToGlue", ("glue:CreateDevEndpoint",), "glue.amazonaws.com", "T1078.004",
                      "iam:PassRole + glue:CreateDevEndpoint gives shell access under the passed role"),
    PassRoleTechnique("PassRoleToDataPipeline", ("datapipeline:CreatePipeline", "datapipeline:PutPipelineDefinition"), "datapipeline.amazonaws.com", "T1078.004",
                      "iam:PassRole + datapipeline:* lets the principal execute a pipeline as the passed role"),
    PassRoleTechnique("PassRoleToCodeBuild", ("codebuild:CreateProject", "codebuild:StartBuild"), "codebuild.amazonaws.com", "T1078.004",
                      "iam:PassRole + codebuild:CreateProject/StartBuild runs a build as the passed role"),
    PassRoleTechnique("PassRoleToSageMaker", ("sagemaker:CreateNotebookInstance",), "sagemaker.amazonaws.com", "T1078.004",
                      "iam:PassRole + sagemaker:CreateNotebookInstance yields a notebook running as the passed role"),
)


# Techniques that let a principal take over a *specific* existing role by
# rewriting that role's policies or trust.
@dataclass(frozen=True)
class RoleTakeoverTechnique:
    id: str
    action: str
    mitre: str
    description: str


ROLE_TAKEOVER_TECHNIQUES: tuple[RoleTakeoverTechnique, ...] = (
    RoleTakeoverTechnique("AttachRolePolicy", "iam:AttachRolePolicy", "T1098",
                          "iam:AttachRolePolicy on a role lets the principal attach AdministratorAccess to it"),
    RoleTakeoverTechnique("PutRolePolicy", "iam:PutRolePolicy", "T1098",
                          "iam:PutRolePolicy on a role lets the principal inline an admin policy onto it"),
    RoleTakeoverTechnique("UpdateAssumeRolePolicy", "iam:UpdateAssumeRolePolicy", "T1098",
                          "iam:UpdateAssumeRolePolicy lets the principal rewrite a role's trust to assume it"),
)


class PrivescAnalyzer:
    def __init__(self, graph: InfraGraph) -> None:
        self._graph = graph

    def analyze(self) -> None:
        principals = self._graph.nodes_of_kinds(
            (NodeKind.USER, NodeKind.ROLE, NodeKind.GROUP)
        )
        role_nodes = self._graph.nodes(NodeKind.ROLE)
        for node in principals:
            perms: PermissionSet | None = node.attrs.get("perms")
            if perms is None:
                continue
            if node.is_admin:
                # Already admin -- nothing to escalate to.
                continue
            self._detect_self_admin(node, perms)
            self._detect_passrole(node, perms, role_nodes)
            self._detect_role_takeover(node, perms, role_nodes)
        self._detect_edit_compute_code()

    # ------------------------------------------------------------------
    def _mark_admin(self, node: Node, technique_id: str, mitre: str, rationale: str) -> None:
        techs = node.attrs.setdefault("privesc_to_admin", [])
        techs.append({"technique": technique_id, "mitre": mitre, "rationale": rationale})
        node.attrs["can_admin"] = True

    def _detect_self_admin(self, node: Node, perms: PermissionSet) -> None:
        for t in SELF_ADMIN_TECHNIQUES:
            granted = (
                perms.allows_all(list(t.actions))
                if t.require_all
                else perms.allows_any(list(t.actions))
            )
            if granted:
                self._mark_admin(node, t.id, t.mitre, t.description)

    def _detect_passrole(
        self, node: Node, perms: PermissionSet, role_nodes: list[Node]
    ) -> None:
        if not perms.allows("iam:PassRole"):
            return
        matched = [t for t in PASSROLE_TECHNIQUES if perms.allows_all(list(t.actions))]
        if not matched:
            return
        for role in role_nodes:
            if role.id == node.id:
                continue
            if not perms.allows("iam:PassRole", role.id):
                continue
            # The pass only succeeds if the target role trusts the service used
            # to run code as it (e.g. passing to Lambda requires the role to
            # trust lambda.amazonaws.com).  The builder records every role's
            # trusted service principals, so require a concrete match.
            trusted: set[str] = role.attrs.get("trusted_services", set())
            technique = next(
                (t for t in matched if t.service_principal in trusted), None
            )
            if technique is None:
                continue
            self._graph.add_edge(
                Edge(
                    src=node.id,
                    dst=role.id,
                    kind=EdgeKind.CAN_PRIVESC,
                    technique=f"iam:PassRole/{technique.id}",
                    rationale=(
                        f"{technique.description}; role {role.name} trusts "
                        f"{technique.service_principal} and is passable, so its "
                        f"privileges become the attacker's"
                    ),
                    mitre=technique.mitre,
                    attrs={"passable_role": role.id},
                )
            )

    def _detect_role_takeover(
        self, node: Node, perms: PermissionSet, role_nodes: list[Node]
    ) -> None:
        for t in ROLE_TAKEOVER_TECHNIQUES:
            for role in role_nodes:
                if role.id == node.id:
                    continue
                if perms.allows(t.action, role.id):
                    edge_added = self._graph.add_edge(
                        Edge(
                            src=node.id,
                            dst=role.id,
                            kind=EdgeKind.CAN_PRIVESC,
                            technique=t.action,
                            rationale=t.description,
                            mitre=t.mitre,
                            attrs={"grants_admin_on_target": True},
                        )
                    )
                    # Controlling the role's policies means it can be made admin.
                    if edge_added:
                        role.attrs.setdefault("controllable_by", []).append(node.id)

    def _detect_edit_compute_code(self) -> None:
        """lambda:UpdateFunctionCode on a function == inheriting its role.

        A principal that can overwrite a function's code runs arbitrary code as
        that function's execution role without needing iam:PassRole.
        """
        functions = self._graph.nodes(NodeKind.FUNCTION)
        principals = self._graph.nodes_of_kinds(
            (NodeKind.USER, NodeKind.ROLE, NodeKind.GROUP)
        )
        for node in principals:
            perms: PermissionSet | None = node.attrs.get("perms")
            if perms is None:
                continue
            for fn in functions:
                if perms.allows("lambda:UpdateFunctionCode", fn.id) or (
                    perms.allows("lambda:UpdateFunctionCode") and perms.allows("lambda:InvokeFunction")
                ):
                    self._graph.add_edge(
                        Edge(
                            src=node.id,
                            dst=fn.id,
                            kind=EdgeKind.CAN_PRIVESC,
                            technique="lambda:UpdateFunctionCode",
                            rationale=(
                                "Principal can overwrite the function's code and "
                                "execute as its execution role"
                            ),
                            mitre="T1648",
                        )
                    )
