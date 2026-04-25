from __future__ import annotations

from typing import Any

import boto3


def paginate(
    client: Any,
    method: str,
    result_key: str,
    **kwargs: Any,
) -> list[dict]:
    items: list[dict] = []
    paginator = client.get_paginator(method)
    for page in paginator.paginate(**kwargs):
        items.extend(page.get(result_key, []))
    return items


def paginate_with_client(
    session: boto3.Session,
    service: str,
    method: str,
    result_key: str,
    region: str | None = None,
    **kwargs: Any,
) -> list[dict]:
    client_kwargs: dict = {}
    if region:
        client_kwargs["region_name"] = region
    client = session.client(service, **client_kwargs)
    return paginate(client, method, result_key, **kwargs)
