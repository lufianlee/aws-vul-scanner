from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query

from aws_vul_scanner.api.dependencies import get_scan_store

router = APIRouter(prefix="/findings", tags=["findings"])


@router.get("/{scan_id}")
async def list_findings(
    scan_id: str,
    severity: str | None = Query(None),
    service: str | None = Query(None),
    account_id: str | None = Query(None),
    standard: str | None = Query(None),
    store: dict = Depends(get_scan_store),
) -> list[dict]:
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")

    findings = result.findings
    if severity:
        findings = [f for f in findings if f.severity.value == severity.upper()]
    if service:
        findings = [f for f in findings if f.service == service]
    if account_id:
        findings = [f for f in findings if f.account_id == account_id]
    if standard:
        findings = [f for f in findings if standard in f.standards]

    return [f.model_dump(mode="json") for f in findings]


@router.get("/{scan_id}/attack-chains")
async def list_attack_chains(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> list[dict]:
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return [c.model_dump(mode="json") for c in result.attack_chains]
