from __future__ import annotations

from pydantic import BaseModel, Field


class ScanRequest(BaseModel):
    mode: str = "single"
    role_name: str | None = None
    regions: list[str] | None = None
    services: list[str] | None = None
    exclude_services: list[str] | None = None
    exclude_resource_types: list[str] | None = None
    standards: list[str] | None = None
    upload_s3: bool = False
    s3_bucket: str | None = None
    output_dir: str = "reports"


class ScanStatusResponse(BaseModel):
    scan_id: str
    status: str
    mode: str
    accounts: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)
    resource_count: int = 0
    finding_count: int = 0
    attack_chain_count: int = 0
    error_message: str | None = None


class ExportS3Request(BaseModel):
    bucket: str | None = None
    prefix: str | None = None
