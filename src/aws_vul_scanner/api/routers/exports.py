from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import HTMLResponse, PlainTextResponse, Response

from aws_vul_scanner.api.dependencies import get_scan_store, get_settings
from aws_vul_scanner.api.schemas import ExportS3Request
from aws_vul_scanner.config import Settings
from aws_vul_scanner.exporters.csv_exporter import export_resources_csv_string
from aws_vul_scanner.exporters.html_exporter import export_html_string
from aws_vul_scanner.exporters.json_exporter import export_json_string
from aws_vul_scanner.exporters.s3_uploader import upload_directory_to_s3
from aws_vul_scanner.exporters.csv_exporter import export_resources_csv
from aws_vul_scanner.exporters.html_exporter import export_html
from aws_vul_scanner.exporters.json_exporter import export_json

router = APIRouter(prefix="/exports", tags=["exports"])


def _get_result(scan_id: str, store: dict):
    result = store.get(scan_id)
    if not result:
        raise HTTPException(status_code=404, detail="Scan not found")
    if result.status != "completed":
        raise HTTPException(status_code=400, detail=f"Scan status is '{result.status}', not completed")
    return result


@router.post("/{scan_id}/csv")
async def export_csv(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> PlainTextResponse:
    result = _get_result(scan_id, store)
    csv_str = export_resources_csv_string(result)
    return PlainTextResponse(
        content=csv_str,
        media_type="text/csv",
        headers={"Content-Disposition": f'attachment; filename="resources_{scan_id}.csv"'},
    )


@router.post("/{scan_id}/json")
async def export_json_endpoint(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> Response:
    result = _get_result(scan_id, store)
    json_str = export_json_string(result)
    return Response(
        content=json_str,
        media_type="application/json",
        headers={"Content-Disposition": f'attachment; filename="findings_{scan_id}.json"'},
    )


@router.post("/{scan_id}/html")
async def export_html_endpoint(
    scan_id: str,
    store: dict = Depends(get_scan_store),
) -> HTMLResponse:
    result = _get_result(scan_id, store)
    html_str = export_html_string(result)
    return HTMLResponse(content=html_str)


@router.post("/{scan_id}/s3")
async def export_s3(
    scan_id: str,
    request: ExportS3Request,
    settings: Settings = Depends(get_settings),
    store: dict = Depends(get_scan_store),
) -> dict:
    result = _get_result(scan_id, store)

    if request.bucket:
        settings.s3_bucket = request.bucket
    if request.prefix:
        settings.s3_prefix = request.prefix

    from pathlib import Path
    import tempfile

    with tempfile.TemporaryDirectory() as tmpdir:
        out = Path(tmpdir)
        export_resources_csv(result, out)
        export_json(result, out / "findings.json")
        export_html(result, out / "report.html")
        uris = upload_directory_to_s3(out, settings, scan_id)

    return {"uploaded": uris}
