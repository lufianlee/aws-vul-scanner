"""Resolve the effective permissions of every IAM principal.

Given the collected IAM resources (users, roles, groups, customer-managed
policies), this builds a :class:`PermissionSet` for each principal by unioning:

* inline policies attached directly to the principal,
* attached managed policies (customer-managed resolved from collected policy
  documents; AWS-managed resolved from the curated table), and
* for users, every policy of every group they belong to.

Unresolvable attached policies (AWS-managed ones we don't have encoded, or
customer policies we failed to collect) are recorded per principal so callers
can flag reduced confidence instead of assuming zero permissions.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from aws_vul_scanner.graph.iam_policy import PermissionSet, parse_policy_document
from aws_vul_scanner.graph.managed_policies import statements_for_managed_arn
from aws_vul_scanner.models import Resource


@dataclass
class ResolvedPrincipal:
    arn: str
    name: str
    kind: str  # "user" | "role" | "group"
    account_id: str
    permissions: PermissionSet
    unresolved_policies: list[str] = field(default_factory=list)
    group_names: list[str] = field(default_factory=list)


class PermissionResolver:
    def __init__(self, resources: list[Resource]) -> None:
        self._resources = resources
        # Customer-managed policy document indexed by ARN.
        self._customer_policy_docs: dict[str, dict] = {}
        # Group name -> ResolvedPrincipal (built first so users can inherit).
        self._groups: dict[str, ResolvedPrincipal] = {}
        self._index_policies()

    def _index_policies(self) -> None:
        for r in self._resources:
            if r.service == "iam" and r.resource_type == "policy":
                doc = r.configuration.get("policy_document")
                if isinstance(doc, dict):
                    self._customer_policy_docs[r.resource_id] = doc

    # ------------------------------------------------------------------
    def _add_inline(self, ps: PermissionSet, config: dict, owner: str) -> None:
        for pol in config.get("inline_policies", []) or []:
            doc = pol.get("policy_document")
            if isinstance(doc, dict):
                name = pol.get("policy_name", "inline")
                ps.add(parse_policy_document(doc), f"{owner}:inline:{name}")

    def _add_attached(
        self, ps: PermissionSet, config: dict, owner: str, unresolved: list[str]
    ) -> None:
        for att in config.get("attached_policies", []) or []:
            arn = att.get("policy_arn", "")
            if not arn:
                continue
            # Customer-managed: resolve from collected documents.
            if arn in self._customer_policy_docs:
                ps.add(
                    parse_policy_document(self._customer_policy_docs[arn]),
                    f"{owner}:attached:{arn}",
                )
                continue
            # AWS-managed: resolve from the curated table.
            managed = statements_for_managed_arn(arn)
            if managed is not None:
                ps.add(parse_policy_document({"Statement": managed}), f"{owner}:managed:{arn}")
                continue
            unresolved.append(arn)

    # ------------------------------------------------------------------
    def resolve(self) -> dict[str, ResolvedPrincipal]:
        """Return a map of principal ARN -> :class:`ResolvedPrincipal`."""
        # Pass 1: groups (needed for user inheritance).
        group_by_name: dict[str, ResolvedPrincipal] = {}
        for r in self._resources:
            if r.service == "iam" and r.resource_type == "group":
                rp = self._resolve_group(r)
                group_by_name[rp.name] = rp
        self._groups = group_by_name

        principals: dict[str, ResolvedPrincipal] = {}
        for rp in group_by_name.values():
            principals[rp.arn] = rp

        # Pass 2: users and roles.
        for r in self._resources:
            if r.service != "iam":
                continue
            if r.resource_type == "user":
                rp = self._resolve_user(r)
                principals[rp.arn] = rp
            elif r.resource_type == "role":
                rp = self._resolve_role(r)
                principals[rp.arn] = rp
        return principals

    def _resolve_group(self, r: Resource) -> ResolvedPrincipal:
        ps = PermissionSet()
        unresolved: list[str] = []
        owner = f"group/{r.resource_name}"
        self._add_inline(ps, r.configuration, owner)
        self._add_attached(ps, r.configuration, owner, unresolved)
        return ResolvedPrincipal(
            arn=r.resource_id,
            name=r.resource_name,
            kind="group",
            account_id=r.account_id,
            permissions=ps,
            unresolved_policies=unresolved,
        )

    def _resolve_user(self, r: Resource) -> ResolvedPrincipal:
        ps = PermissionSet()
        unresolved: list[str] = []
        owner = f"user/{r.resource_name}"
        self._add_inline(ps, r.configuration, owner)
        self._add_attached(ps, r.configuration, owner, unresolved)
        group_names = list(r.configuration.get("groups", []) or [])
        for gname in group_names:
            g = self._groups.get(gname)
            if g is not None:
                # Inherit the group's already-resolved statements.
                ps.statements.extend(g.permissions.statements)
                ps.sources.extend(g.permissions.sources)
                unresolved.extend(g.unresolved_policies)
        return ResolvedPrincipal(
            arn=r.resource_id,
            name=r.resource_name,
            kind="user",
            account_id=r.account_id,
            permissions=ps,
            unresolved_policies=unresolved,
            group_names=group_names,
        )

    def _resolve_role(self, r: Resource) -> ResolvedPrincipal:
        ps = PermissionSet()
        unresolved: list[str] = []
        owner = f"role/{r.resource_name}"
        self._add_inline(ps, r.configuration, owner)
        self._add_attached(ps, r.configuration, owner, unresolved)
        return ResolvedPrincipal(
            arn=r.resource_id,
            name=r.resource_name,
            kind="role",
            account_id=r.account_id,
            permissions=ps,
            unresolved_policies=unresolved,
        )
