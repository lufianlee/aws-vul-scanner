"""Offline attack-path graph analysis command.

Runs the deterministic graph engine against a previously saved scan
(``findings.json``, which embeds the full resource inventory) or a raw resource
JSON array.  No AWS or Bedrock calls are made, so it works entirely offline and
is the fastest way to inspect chaining exposure.
"""

from __future__ import annotations

import json
from pathlib import Path

import typer
from rich.console import Console
from rich.table import Table
from rich.tree import Tree

from aws_vul_scanner.graph import AttackPathEngine
from aws_vul_scanner.models import Resource

console = Console()
graph_app = typer.Typer(help="Offline deterministic attack-path graph analysis")

_SEV_STYLE = {
    "CRITICAL": "bold white on red",
    "HIGH": "bold red",
    "MEDIUM": "yellow",
    "LOW": "cyan",
    "INFO": "dim",
}


def _load_resources(path: Path) -> list[Resource]:
    if path.is_dir():
        path = path / "findings.json"
    if not path.exists():
        raise typer.BadParameter(f"No such file: {path}")
    data = json.loads(path.read_text(encoding="utf-8"))
    if isinstance(data, dict) and "resources" in data:
        raw = data["resources"]
    elif isinstance(data, list):
        raw = data
    else:
        raise typer.BadParameter(
            "Input must be a scan findings.json or a JSON array of resources"
        )
    return [Resource.model_validate(r) for r in raw]


@graph_app.command("analyze")
def analyze(
    source: str = typer.Argument(
        ..., help="Path to a scan report dir, findings.json, or resources JSON array"
    ),
    show_steps: bool = typer.Option(True, "--steps/--no-steps", help="Show per-hop steps"),
    min_severity: str = typer.Option(
        "INFO", "--min-severity", help="CRITICAL|HIGH|MEDIUM|LOW|INFO"
    ),
) -> None:
    """Enumerate provable attack chains from a saved scan, fully offline."""
    resources = _load_resources(Path(source))
    console.print(f"Loaded [cyan]{len(resources)}[/] resources; building attack graph…")

    engine = AttackPathEngine()
    chains = engine.analyze(resources)

    order = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3, "INFO": 4}
    threshold = order.get(min_severity.upper(), 4)
    chains = [c for c in chains if order.get(c.severity.value, 4) <= threshold]

    if engine.graph is not None:
        stats = engine.graph.stats()
        console.print(
            f"Graph: [cyan]{stats.get('nodes', 0)}[/] nodes, "
            f"[cyan]{stats.get('edges', 0)}[/] edges"
        )

    if not chains:
        console.print("[green]No attack chains found at the requested severity.[/]")
        return

    summary = Table(title="Attack Chains")
    summary.add_column("Severity")
    summary.add_column("Objective")
    summary.add_column("Conf.")
    summary.add_column("Entry")
    summary.add_column("Title")
    for c in chains:
        style = _SEV_STYLE.get(c.severity.value, "")
        summary.add_row(
            f"[{style}]{c.severity.value}[/]",
            (c.objective or "").replace("_", " "),
            f"{int(round(c.confidence * 100))}%",
            c.entry_point or "",
            c.title,
        )
    console.print(summary)

    if not show_steps:
        return

    for c in chains:
        style = _SEV_STYLE.get(c.severity.value, "")
        tree = Tree(f"[{style}]{c.severity.value}[/] {c.title}  ({c.source})")
        if c.mitre_techniques:
            tree.add(f"MITRE ATT&CK: {', '.join(c.mitre_techniques)}")
        for step in c.steps:
            label = f"[{step.order}] [{step.service}] {step.description}"
            if step.technique:
                label += f"  ⟨{step.technique}⟩"
            tree.add(label)
        if c.blast_radius:
            tree.add(f"Blast radius: {'; '.join(c.blast_radius)}")
        console.print(tree)
