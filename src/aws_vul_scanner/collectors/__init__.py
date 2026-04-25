"""Collector registry and discovery for AWS resource collectors."""

from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from aws_vul_scanner.collectors.base import BaseCollector

COLLECTOR_REGISTRY: dict[str, type[BaseCollector]] = {}


def register_collector(cls: type[BaseCollector]) -> type[BaseCollector]:
    """Class decorator that registers a collector by its service_name."""
    COLLECTOR_REGISTRY[cls.service_name] = cls
    return cls


def get_all_collectors() -> dict[str, type[BaseCollector]]:
    """Return a copy of the collector registry.

    Importing this module triggers the side-effect imports below, which
    ensures every collector file has been loaded and each decorated class
    has been registered.
    """
    return dict(COLLECTOR_REGISTRY)


# Side-effect imports: loading each module executes @register_collector.
from aws_vul_scanner.collectors import (  # noqa: E402, F401
    apigateway,
    cloudfront,
    cloudtrail,
    dynamodb,
    ec2,
    ecs,
    eks,
    elb,
    guardduty,
    iam,
    kms,
    lambda_,
    rds,
    route53,
    s3,
    secretsmanager,
    sns,
    sqs,
    vpc,
)
