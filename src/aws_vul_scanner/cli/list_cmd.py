from __future__ import annotations

import typer
from rich.console import Console
from rich.table import Table

from aws_vul_scanner.aws.session import SessionFactory
from aws_vul_scanner.cli.callbacks import get_settings
from aws_vul_scanner.collectors import COLLECTOR_REGISTRY

console = Console()
list_app = typer.Typer(help="List available resources")


@list_app.command("services")
def list_services() -> None:
    """List all supported AWS services for scanning."""
    table = Table(title="Supported Services")
    table.add_column("Service Key", style="cyan")
    table.add_column("Class", style="green")

    for name, cls in sorted(COLLECTOR_REGISTRY.items()):
        table.add_row(name, cls.__name__)

    console.print(table)
    console.print(f"\nTotal: {len(COLLECTOR_REGISTRY)} services")


@list_app.command("regions")
def list_regions() -> None:
    """List available AWS regions."""
    settings = get_settings()
    factory = SessionFactory(settings)
    ec2 = factory.base_session.client("ec2", region_name=settings.aws_region)
    resp = ec2.describe_regions(AllRegions=False)

    table = Table(title="Available AWS Regions")
    table.add_column("Region", style="cyan")
    table.add_column("Endpoint", style="dim")

    for r in sorted(resp["Regions"], key=lambda x: x["RegionName"]):
        table.add_row(r["RegionName"], r["Endpoint"])

    console.print(table)


@list_app.command("accounts")
def list_accounts() -> None:
    """List AWS Organization accounts (org mode only)."""
    settings = get_settings()
    settings.mode = "organization"
    factory = SessionFactory(settings)

    try:
        accounts = factory.get_org_accounts()
    except Exception as e:
        console.print(f"[red]Failed to list accounts: {e}[/red]")
        console.print("[dim]Make sure you have organizations:ListAccounts permission.[/dim]")
        raise typer.Exit(1)

    table = Table(title="Organization Accounts")
    table.add_column("Account ID", style="cyan")
    table.add_column("Name", style="green")
    table.add_column("Email", style="dim")
    table.add_column("Status")

    for a in accounts:
        table.add_row(a["id"], a["name"], a["email"], a["status"])

    console.print(table)
    console.print(f"\nTotal: {len(accounts)} active accounts")
