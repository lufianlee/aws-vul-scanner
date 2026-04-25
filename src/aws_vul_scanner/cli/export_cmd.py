from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console

from aws_vul_scanner.cli.callbacks import get_settings
from aws_vul_scanner.exporters.csv_exporter import export_resources_csv
from aws_vul_scanner.exporters.html_exporter import export_html
from aws_vul_scanner.exporters.json_exporter import export_json
from aws_vul_scanner.exporters.s3_uploader import upload_directory_to_s3
from aws_vul_scanner.models import ScanResult

console = Console()
export_app = typer.Typer(help="Export scan results")


def _load_result(scan_dir: Path) -> ScanResult:
    findings_path = scan_dir / "findings.json"
    if not findings_path.exists():
        console.print(f"[red]findings.json not found in {scan_dir}[/red]")
        raise typer.Exit(1)
    with open(findings_path) as f:
        data = json.load(f)
    return ScanResult.model_validate(data)


@export_app.command("csv")
def export_csv(
    scan_dir: str = typer.Argument(..., help="Path to scan result directory"),
    output: str = typer.Option(".", "--output", "-o", help="Output directory for CSV files"),
) -> None:
    """Export resource inventory as CSV files (one per account)."""
    result = _load_result(Path(scan_dir))
    paths = export_resources_csv(result, output)
    for p in paths:
        console.print(f"[green]CSV exported: {p}[/green]")


@export_app.command("json")
def export_json_cmd(
    scan_dir: str = typer.Argument(..., help="Path to scan result directory"),
    output: str = typer.Option("findings.json", "--output", "-o", help="Output JSON file path"),
) -> None:
    """Export findings as JSON."""
    result = _load_result(Path(scan_dir))
    path = export_json(result, output)
    console.print(f"[green]JSON exported: {path}[/green]")


@export_app.command("html")
def export_html_cmd(
    scan_dir: str = typer.Argument(..., help="Path to scan result directory"),
    output: str = typer.Option("report.html", "--output", "-o", help="Output HTML file path"),
) -> None:
    """Export findings as an HTML report."""
    result = _load_result(Path(scan_dir))
    path = export_html(result, output)
    console.print(f"[green]HTML report exported: {path}[/green]")


@export_app.command("s3")
def export_s3(
    scan_dir: str = typer.Argument(..., help="Path to scan result directory"),
    bucket: Optional[str] = typer.Option(None, "--bucket", "-b", help="S3 bucket name"),
    scan_id: Optional[str] = typer.Option(None, "--scan-id", help="Scan ID for S3 prefix"),
) -> None:
    """Upload scan results to S3."""
    settings = get_settings()
    if bucket:
        settings.s3_bucket = bucket

    scan_path = Path(scan_dir)
    resolved_scan_id = scan_id or scan_path.name

    uris = upload_directory_to_s3(scan_path, settings, resolved_scan_id)
    for uri in uris:
        console.print(f"[green]Uploaded: {uri}[/green]")
