from __future__ import annotations

from functools import lru_cache

from aws_vul_scanner.config import Settings
from aws_vul_scanner.models import ScanResult

_scan_store: dict[str, ScanResult] = {}


@lru_cache
def get_settings() -> Settings:
    return Settings()


def get_scan_store() -> dict[str, ScanResult]:
    return _scan_store
