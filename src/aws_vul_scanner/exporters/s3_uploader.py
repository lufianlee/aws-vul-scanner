from __future__ import annotations

from pathlib import Path

import boto3
import structlog

from aws_vul_scanner.config import Settings

logger = structlog.get_logger()

CONTENT_TYPES = {
    ".csv": "text/csv",
    ".json": "application/json",
    ".html": "text/html",
}


def upload_to_s3(
    file_path: str | Path,
    settings: Settings,
    scan_id: str,
    session: boto3.Session | None = None,
) -> str:
    file_path = Path(file_path)
    if not settings.s3_bucket:
        raise ValueError("S3 bucket not configured (SCANNER_S3_BUCKET)")

    if session is None:
        session = boto3.Session()

    s3 = session.client("s3")
    key = f"{settings.s3_prefix}/{scan_id}/{file_path.name}"
    content_type = CONTENT_TYPES.get(file_path.suffix, "application/octet-stream")

    s3.upload_file(
        str(file_path),
        settings.s3_bucket,
        key,
        ExtraArgs={
            "ContentType": content_type,
            "Metadata": {"scan-id": scan_id},
        },
    )

    s3_uri = f"s3://{settings.s3_bucket}/{key}"
    logger.info("uploaded_to_s3", path=s3_uri)
    return s3_uri


def upload_directory_to_s3(
    directory: str | Path,
    settings: Settings,
    scan_id: str,
    session: boto3.Session | None = None,
) -> list[str]:
    directory = Path(directory)
    uris: list[str] = []
    for file_path in sorted(directory.iterdir()):
        if file_path.is_file():
            uri = upload_to_s3(file_path, settings, scan_id, session)
            uris.append(uri)
    return uris
