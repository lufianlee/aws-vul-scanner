"""Integration: the deterministic graph engine is wired into the scan pipeline.

Verifies that ``Scanner.analyze_resources`` runs the offline graph engine and
populates ``ScanResult.attack_chains`` with proven chains, without invoking
Bedrock (LLM chains disabled) or any AWS API.
"""

from __future__ import annotations

import asyncio

from aws_vul_scanner.config import Settings
from aws_vul_scanner.models import ScanResult
from aws_vul_scanner.scanner import Scanner

from tests.unit.graph import fixtures as fx


def _vulnerable_env():
    return [
        fx.security_group("sg-web", world_open_ports=[("tcp", 22, 22)]),
        fx.ec2_instance("i-app", public_ip="1.2.3.4", sg_ids=["sg-web"], profile_role="AppRole", imdsv1=True),
        fx.iam_role(
            "AppRole",
            trust=fx.trust_service("ec2.amazonaws.com"),
            inline={
                "read": fx.allow(
                    "secretsmanager:GetSecretValue",
                    f"arn:aws:secretsmanager:us-east-1:{fx.ACCOUNT}:secret:db-creds",
                )
            },
        ),
        fx.secret("db-creds"),
    ]


class _NoAnalyzer:
    """Stub ResourceAnalyzer that returns no findings (skips Bedrock)."""

    def __init__(self, settings):
        pass

    async def analyze(self, resources):
        return []


def test_scanner_populates_deterministic_chains(monkeypatch):
    # Disable LLM chains so only the offline graph engine runs; stub the
    # resource analyzer so no Bedrock client is constructed.
    settings = Settings(enable_graph_engine=True, enable_llm_chains=False)
    scanner = Scanner.__new__(Scanner)
    scanner.settings = settings

    import aws_vul_scanner.analyzers.analyzer as analyzer_mod

    monkeypatch.setattr(analyzer_mod, "ResourceAnalyzer", _NoAnalyzer)

    result = ScanResult(mode="single", resources=_vulnerable_env())
    asyncio.run(scanner.analyze_resources(result))

    assert result.attack_chains, "graph engine should have produced chains"
    assert all(c.source == "deterministic" for c in result.attack_chains)
    exfil = [c for c in result.attack_chains if c.objective == "data_exfiltration"]
    assert exfil
    assert any(c.affected_resources[-1].endswith("secret:db-creds") for c in exfil)


def test_graph_engine_can_be_disabled(monkeypatch):
    settings = Settings(enable_graph_engine=False, enable_llm_chains=False)
    scanner = Scanner.__new__(Scanner)
    scanner.settings = settings

    import aws_vul_scanner.analyzers.analyzer as analyzer_mod

    monkeypatch.setattr(analyzer_mod, "ResourceAnalyzer", _NoAnalyzer)

    result = ScanResult(mode="single", resources=_vulnerable_env())
    asyncio.run(scanner.analyze_resources(result))

    assert result.attack_chains == []
