"""Integration test for the offline `graph analyze` CLI command."""

from __future__ import annotations

import json

from typer.testing import CliRunner

from aws_vul_scanner.cli.main import app
from aws_vul_scanner.models import ScanResult

from tests.unit.graph import fixtures as fx

runner = CliRunner()


def _write_scan(tmp_path):
    resources = [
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
    result = ScanResult(mode="single", resources=resources, status="completed")
    findings = tmp_path / "findings.json"
    findings.write_text(json.dumps(result.model_dump(mode="json"), default=str))
    return findings


def test_graph_analyze_reports_chain(tmp_path):
    findings = _write_scan(tmp_path)
    res = runner.invoke(app, ["graph", "analyze", str(findings)])
    assert res.exit_code == 0, res.output
    assert "Attack Chains" in res.output
    assert "data exfiltration" in res.output
    assert "CRITICAL" in res.output


def test_graph_analyze_accepts_directory(tmp_path):
    _write_scan(tmp_path)
    res = runner.invoke(app, ["graph", "analyze", str(tmp_path)])
    assert res.exit_code == 0, res.output
    assert "Attack Chains" in res.output


def test_graph_analyze_min_severity_filters(tmp_path):
    findings = _write_scan(tmp_path)
    # Only the internet->secret CRITICAL chain exists; filtering to CRITICAL keeps it,
    # and there is no LOW chain so the summary still renders the critical one.
    res = runner.invoke(app, ["graph", "analyze", str(findings), "--min-severity", "CRITICAL"])
    assert res.exit_code == 0, res.output
    assert "CRITICAL" in res.output


def test_graph_analyze_help():
    res = runner.invoke(app, ["graph", "--help"])
    assert res.exit_code == 0
    assert "analyze" in res.output
