"""IAM policy evaluation primitives.

A faithful-but-pragmatic re-implementation of the parts of AWS IAM policy
evaluation that matter for attack-path analysis:

* Action pattern matching with ``*`` / ``?`` wildcards, case-insensitive
  (IAM actions are case-insensitive).
* Resource ARN matching with wildcards.
* Explicit ``Deny`` overriding ``Allow`` (the core IAM decision rule).
* ``NotAction`` / ``NotResource`` handling.

What it deliberately does **not** do: full condition-key evaluation, session
policies, permission boundaries as a hard gate, or SCP evaluation.  Conditions
are surfaced (``has_conditions``) so callers can lower confidence rather than
silently trusting an unconditional grant.  This keeps the evaluator honest:
it answers "could this action be allowed on this resource", which is exactly
what attack-path reachability needs.
"""

from __future__ import annotations

import fnmatch
from dataclasses import dataclass, field
from enum import Enum
from typing import Any


class Effect(str, Enum):
    ALLOW = "Allow"
    DENY = "Deny"


class Decision(str, Enum):
    ALLOWED = "allowed"
    DENIED = "denied"
    IMPLICIT_DENY = "implicit_deny"


def _as_list(value: Any) -> list[Any]:
    """Normalize an IAM field that may be a scalar, list, or missing."""
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def action_matches(pattern: str, action: str) -> bool:
    """Return True if IAM *action* is covered by *pattern*.

    Matching is case-insensitive (``S3:GetObject`` == ``s3:getobject``) and
    supports ``*`` and ``?`` wildcards, matching real IAM semantics where
    ``*`` in an action even spans the ``:`` service separator.
    """
    return fnmatch.fnmatch(action.lower(), pattern.lower())


def resource_matches(pattern: str, resource: str) -> bool:
    """Return True if ARN *resource* is covered by ARN *pattern*.

    ``*`` matches any run of characters (including ``:``), matching IAM's ARN
    wildcard behavior.  ``"*"`` alone matches everything.
    """
    if pattern == "*":
        return True
    return fnmatch.fnmatch(resource, pattern)


@dataclass(frozen=True)
class Statement:
    """A single normalized IAM policy statement."""

    effect: Effect
    actions: tuple[str, ...]
    not_actions: tuple[str, ...]
    resources: tuple[str, ...]
    not_resources: tuple[str, ...]
    has_conditions: bool
    sid: str = ""
    principals: tuple[str, ...] = ()  # only meaningful on resource/trust policies

    def covers_action(self, action: str) -> bool:
        if self.not_actions:
            return not any(action_matches(p, action) for p in self.not_actions)
        return any(action_matches(p, action) for p in self.actions)

    def covers_resource(self, resource: str) -> bool:
        # A statement with neither Resource nor NotResource (typical of trust
        # policies) is treated as resource-agnostic.
        if not self.resources and not self.not_resources:
            return True
        if self.not_resources:
            return not any(resource_matches(p, resource) for p in self.not_resources)
        return any(resource_matches(p, resource) for p in self.resources)


def _extract_principals(raw: Any) -> tuple[str, ...]:
    """Flatten a ``Principal`` block into a tuple of principal strings.

    Handles ``"*"``, ``{"AWS": "..."}``, ``{"Service": [...]}``,
    ``{"Federated": "..."}`` and list values.
    """
    if raw is None:
        return ()
    if isinstance(raw, str):
        return (raw,)
    principals: list[str] = []
    if isinstance(raw, dict):
        for value in raw.values():
            principals.extend(str(v) for v in _as_list(value))
    return tuple(principals)


def parse_statement(raw: dict[str, Any]) -> Statement | None:
    """Parse one raw statement dict into a :class:`Statement`.

    Returns ``None`` for malformed statements rather than raising, so a single
    bad statement never sinks a whole scan.
    """
    if not isinstance(raw, dict):
        return None
    effect_raw = str(raw.get("Effect", "")).strip()
    if effect_raw not in ("Allow", "Deny"):
        return None

    principal_raw = raw.get("Principal")
    not_principal = raw.get("NotPrincipal")
    principals = _extract_principals(principal_raw)
    # NotPrincipal is rare and inverts semantics; record it as a wildcard-ish
    # marker so trust analysis can flag it as suspicious rather than misread it.
    if not_principal is not None and not principals:
        principals = ("NotPrincipal:" + ",".join(_extract_principals(not_principal)),)

    return Statement(
        effect=Effect(effect_raw),
        actions=tuple(str(a) for a in _as_list(raw.get("Action"))),
        not_actions=tuple(str(a) for a in _as_list(raw.get("NotAction"))),
        resources=tuple(str(r) for r in _as_list(raw.get("Resource"))),
        not_resources=tuple(str(r) for r in _as_list(raw.get("NotResource"))),
        has_conditions=bool(raw.get("Condition")),
        sid=str(raw.get("Sid", "")),
        principals=principals,
    )


def parse_policy_document(doc: Any) -> list[Statement]:
    """Parse an IAM policy document into a list of :class:`Statement`."""
    if not isinstance(doc, dict):
        return []
    statements: list[Statement] = []
    for raw in _as_list(doc.get("Statement")):
        parsed = parse_statement(raw)
        if parsed is not None:
            statements.append(parsed)
    return statements


@dataclass
class PermissionSet:
    """The effective, resolved permissions of a principal.

    A flat list of :class:`Statement` objects gathered from inline policies,
    attached managed policies, and (for users) group policies.  ``allows`` runs
    the IAM decision algorithm (explicit deny wins) against this set.
    """

    statements: list[Statement] = field(default_factory=list)
    # Human-readable provenance for each statement source, for evidence output.
    sources: list[str] = field(default_factory=list)

    def add(self, statements: list[Statement], source: str) -> None:
        for s in statements:
            self.statements.append(s)
            self.sources.append(source)

    def decision(self, action: str, resource: str = "*") -> Decision:
        allowed = False
        for st in self.statements:
            if not st.covers_action(action):
                continue
            if not st.covers_resource(resource):
                continue
            if st.effect is Effect.DENY:
                return Decision.DENIED
            allowed = True
        return Decision.ALLOWED if allowed else Decision.IMPLICIT_DENY

    def allows(self, action: str, resource: str = "*") -> bool:
        return self.decision(action, resource) is Decision.ALLOWED

    def allows_any(self, actions: list[str], resource: str = "*") -> bool:
        return any(self.allows(a, resource) for a in actions)

    def allows_all(self, actions: list[str], resource: str = "*") -> bool:
        return all(self.allows(a, resource) for a in actions)

    def matching_statements(self, action: str, resource: str = "*") -> list[Statement]:
        """Allowing statements for (action, resource) with no overriding deny."""
        if self.decision(action, resource) is not Decision.ALLOWED:
            return []
        return [
            st
            for st in self.statements
            if st.effect is Effect.ALLOW
            and st.covers_action(action)
            and st.covers_resource(resource)
        ]

    def is_admin(self) -> bool:
        """True if the principal effectively has ``*`` on ``*`` (AdministratorAccess).

        The probe action ``"*"`` is only matched by a statement whose Action is
        itself ``"*"`` (or a superset like ``"*:*"``), i.e. genuine
        AdministratorAccess — not by a scoped grant such as ``"s3:*"``.
        """
        return self.allows("*", "*")
