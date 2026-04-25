"""Base collector abstract class for all AWS service collectors."""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any

import boto3
import structlog

from aws_vul_scanner.models import Resource

logger = structlog.get_logger()


class BaseCollector(ABC):
    """Abstract base class that every service collector must inherit from."""

    service_name: str = ""

    def __init__(
        self,
        session: boto3.Session,
        account_id: str,
        regions: list[str],
    ) -> None:
        self.session = session
        self.account_id = account_id
        self.regions = regions
        self.logger = structlog.get_logger().bind(collector=self.service_name)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @abstractmethod
    def collect(self) -> list[Resource]:
        """Collect all resources for this service across configured regions."""
        ...

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    @property
    def _is_global(self) -> bool:
        """Return True for global services (IAM, S3 bucket listing, etc.)."""
        return False

    def _get_client(self, service: str, region: str | None = None) -> Any:
        """Create a boto3 client, optionally for a specific region."""
        kwargs: dict[str, Any] = {}
        if region:
            kwargs["region_name"] = region
        return self.session.client(service, **kwargs)

    def _build_resource(
        self,
        region: str,
        resource_type: str,
        resource_id: str,
        resource_name: str = "",
        configuration: dict[str, Any] | None = None,
        tags: dict[str, str] | None = None,
    ) -> Resource:
        """Construct a Resource model with common fields pre-filled."""
        return Resource(
            account_id=self.account_id,
            region=region,
            service=self.service_name,
            resource_type=resource_type,
            resource_id=resource_id,
            resource_name=resource_name,
            configuration=configuration or {},
            tags=tags or {},
        )

    @staticmethod
    def _parse_tags(tag_list: list[dict[str, str]] | None) -> dict[str, str]:
        """Convert AWS tag format ``[{"Key":"k","Value":"v"}]`` to flat dict."""
        if not tag_list:
            return {}
        return {t["Key"]: t["Value"] for t in tag_list if "Key" in t and "Value" in t}
