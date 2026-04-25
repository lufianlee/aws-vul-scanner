from __future__ import annotations

from typing import Optional

import typer
from rich.console import Console
from rich.progress import Progress, SpinnerColumn, TextColumn
from rich.table import Table

from aws_vul_scanner.cli.callbacks import get_settings
from aws_vul_scanner.scanner import Scanner

console = Console()
scan_app = typer.Typer(help="Run vulnerability scans")


@scan_app.command("run")
def run_scan(
    mode: str = typer.Option("single", "--mode", "-m", help="Scan mode: single or organization"),
    role_name: Optional[str] = typer.Option(None, "--role-name", help="IAM role name to assume in org accounts"),
    regions: Optional[str] = typer.Option(None, "--regions", help="Comma-separated regions to scan"),
    services: Optional[str] = typer.Option(None, "--services", "-s", help="Comma-separated services to scan"),
    exclude_services: Optional[str] = typer.Option(
        None,
        "--exclude-services", "-x",
        help="Comma-separated services to exclude (e.g. 'iam,vpc'). Applied after --services.",
    ),
    exclude_resource_types: Optional[str] = typer.Option(
        None,
        "--exclude-resource-types", "-X",
        help="Comma-separated 'service:resource_type' pairs to exclude (e.g. 'iam:role,ec2:subnet').",
    ),
    output_dir: str = typer.Option("reports", "--output", "-o", help="Output directory for reports"),
    upload_s3: bool = typer.Option(False, "--s3", help="Upload results to S3"),
    s3_bucket: Optional[str] = typer.Option(None, "--s3-bucket", help="S3 bucket name"),
) -> None:
    """Run a vulnerability scan against AWS accounts."""
    settings = get_settings()
    settings.mode = mode

    if role_name:
        settings.org_role_name = role_name
    if s3_bucket:
        settings.s3_bucket = s3_bucket
    if exclude_services:
        settings.exclude_services = exclude_services
    if exclude_resource_types:
        settings.exclude_resource_types = exclude_resource_types

    region_list = [r.strip() for r in regions.split(",") if r.strip()] if regions else None
    service_list = [s.strip() for s in services.split(",") if s.strip()] if services else None

    scanner = Scanner(settings)

    with Progress(
        SpinnerColumn(),
        TextColumn("[progress.description]{task.description}"),
        console=console,
    ) as progress:
        progress.add_task("Scanning AWS resources...", total=None)
        result = scanner.run(
            regions=region_list,
            services=service_list,
            output_dir=output_dir,
            upload_s3=upload_s3,
        )

    table = Table(title="Scan Summary")
    table.add_column("Metric", style="cyan")
    table.add_column("Value", style="green")
    table.add_row("Scan ID", result.scan_id)
    table.add_row("Status", result.status)
    table.add_row("Mode", result.mode)
    table.add_row("Accounts", str(len(result.accounts)))
    table.add_row("Regions", str(len(result.regions)))
    table.add_row("Resources", str(len(result.resources)))
    table.add_row("Findings", str(len(result.findings)))
    table.add_row("Attack Chains", str(len(result.attack_chains)))

    severity_counts: dict[str, int] = {}
    for f in result.findings:
        severity_counts[f.severity.value] = severity_counts.get(f.severity.value, 0) + 1
    for sev in ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]:
        if sev in severity_counts:
            table.add_row(f"  {sev}", str(severity_counts[sev]))

    console.print(table)

    if result.error_message:
        console.print(f"[red]Error: {result.error_message}[/red]")
    else:
        console.print(f"\n[green]Reports saved to: {output_dir}/{result.scan_id}/[/green]")
