from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from aws_vul_scanner.api.dependencies import get_scan_store
from aws_vul_scanner.models import Resource

router = APIRouter(prefix="/resources", tags=["resources"])


@router.get("/{scan_id}")
async def list_resources(
    scan_id: str,
    account_id: str | None = Query(None),
    region: str | None = Query(None),
    service: str | None = Query(None),
    store: dict = Depends(get_scan_store),
) -> list[dict]:
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")

    resources = result.resources
    if account_id:
        resources = [r for r in resources if r.account_id == account_id]
    if region:
        resources = [r for r in resources if r.region == region]
    if service:
        resources = [r for r in resources if r.service == service]

    return [r.model_dump(mode="json") for r in resources]
