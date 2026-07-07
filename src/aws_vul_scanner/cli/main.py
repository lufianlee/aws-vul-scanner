from __future__ import annotations

import typer

from aws_vul_scanner.cli.callbacks import common_options
from aws_vul_scanner.cli.export_cmd import export_app
from aws_vul_scanner.cli.graph_cmd import graph_app
from aws_vul_scanner.cli.list_cmd import list_app
from aws_vul_scanner.cli.scan_cmd import scan_app

app = typer.Typer(
    name="aws-vul-scanner",
    help="AWS Vulnerability Scanner - Bedrock LLM-powered security analysis",
    no_args_is_help=True,
)

app.add_typer(scan_app, name="scan")
app.add_typer(export_app, name="export")
app.add_typer(list_app, name="list")
app.add_typer(graph_app, name="graph")


@app.callback()
def main(
    profile: str = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    region: str = typer.Option(None, "--region", "-r", help="Default AWS region"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
) -> None:
    """AWS Vulnerability Scanner powered by Amazon Bedrock."""
    common_options(profile=profile, region=region, verbose=verbose)


if __name__ == "__main__":
    app()
