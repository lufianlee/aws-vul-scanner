from __future__ import annotations

from typing import Optional

import typer

from aws_vul_scanner.config import Settings
from aws_vul_scanner.utils.logging import setup_logging

_settings: Settings | None = None


def get_settings() -> Settings:
    global _settings
    if _settings is None:
        _settings = Settings()
    return _settings


def common_options(
    profile: Optional[str] = typer.Option(None, "--profile", "-p", help="AWS profile name"),
    region: Optional[str] = typer.Option(None, "--region", "-r", help="Default AWS region"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Enable debug logging"),
) -> None:
    settings = get_settings()
    if profile:
        settings.aws_profile = profile
    if region:
        settings.aws_region = region
    setup_logging("DEBUG" if verbose else settings.log_level)
