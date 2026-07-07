"""Deterministic AWS attack-path graph engine.

This subsystem complements the LLM-based analysis (``analyzers/``) with a
*provable* attack-path engine modeled on tools such as PMapper, BloodHound,
and Cartography.  It builds a typed graph of principals, resources, IAM
permissions, trust relationships, and network reachability from collected
resource configuration, then traverses that graph to discover multi-step
attack chains that are grounded in configuration rather than inferred by a
language model.

Nothing in this package performs network or AWS API calls; it operates purely
on the ``Resource`` objects produced by the collectors, which makes it fully
testable offline against synthetic fixture environments.
"""

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aws_vul_scanner.graph.engine import AttackPathEngine

__all__ = ["AttackPathEngine"]


def __getattr__(name: str):  # pragma: no cover - thin lazy re-export
    if name == "AttackPathEngine":
        from aws_vul_scanner.graph.engine import AttackPathEngine

        return AttackPathEngine
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
