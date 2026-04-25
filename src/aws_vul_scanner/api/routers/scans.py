from __future__ import annotations

import asyncio

from fastapi import APIRouter, BackgroundTasks, Depends, HTTPException

from aws_vul_scanner.api.dependencies import get_scan_store, get_settings
from aws_vul_scanner.api.schemas import ScanRequest, ScanStatusResponse
from aws_vul_scanner.config import Settings
from aws_vul_scanner.models import ScanResult
from aws_vul_scanner.scanner import Scanner

router = APIRouter(prefix="/scans", tags=["scans"])


async def _run_scan(scan_id: str, request: ScanRequest, settings: Settings, store: dict) -> None:
    settings.mode = request.mode
    if request.role_name:
        settings.org_role_name = request.role_name
    if request.s3_bucket:
        settings.s3_bucket = request.s3_bucket
    if request.standards:
        settings.standards = ",".join(request.standards)
    if request.exclude_services:
        settings.exclude_services = ",".join(request.exclude_services)
    if request.exclude_resource_types:
        settings.exclude_resource_types = ",".join(request.exclude_resource_types)

    scanner = Scanner(settings)
    result = await scanner.run_async(
        regions=request.regions,
        services=request.services,
        output_dir=request.output_dir,
        upload_s3=request.upload_s3,
    )
    result.scan_id = scan_id
    store[scan_id] = result


@router.post("", response_model=ScanStatusResponse)
async def create_scan(
    request: ScanRequest,
    background_tasks: BackgroundTasks,
    settings: Settings = Depends(get_settings),
    store: dict = Depends(get_scan_store),
) -> ScanStatusResponse:
    result = ScanResult(mode=request.mode, status="pending")
    store[result.scan_id] = result

    background_tasks.add_task(_run_scan, result.scan_id, request, settings, store)

    return ScanStatusResponse(
        scan_id=result.scan_id,
        status="pending",
        mode=request.mode,
    )


@router.get("/{scan_id}", response_model=ScanStatusResponse)
async def get_scan(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> ScanStatusResponse:
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")

    return ScanStatusResponse(
        scan_id=result.scan_id,
        status=result.status,
        mode=result.mode,
        accounts=result.accounts,
        regions=result.regions,
        resource_count=len(result.resources),
        finding_count=len(result.findings),
        attack_chain_count=len(result.attack_chains),
        error_message=result.error_message,
    )


@router.get("/{scan_id}/status")
async def get_scan_status(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> dict:
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    return {"scan_id": scan_id, "status": result.status}
