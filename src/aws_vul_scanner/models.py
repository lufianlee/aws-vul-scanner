from __future__ import annotations

import uuid
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Literal

from pydantic import BaseModel, Field


class SeverityLevel(str, Enum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Resource(BaseModel):
    account_id: str
    region: str
    service: str
    resource_type: str
    resource_id: str
    resource_name: str = ""
    configuration: dict[str, Any] = Field(default_factory=dict)
    collected_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    tags: dict[str, str] = Field(default_factory=dict)


class Finding(BaseModel):
    finding_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    resource_id: str
    account_id: str
    region: str
    service: str
    severity: SeverityLevel
    title: str
    description: str
    standards: list[str] = Field(default_factory=list)
    recommendation: str = ""
    attack_vector: str | None = None
    evidence: dict[str, Any] = Field(default_factory=dict)


class AttackChain(BaseModel):
    chain_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    account_id: str
    title: str
    description: str
    severity: SeverityLevel
    steps: list[AttackStep] = Field(default_factory=list)
    affected_resources: list[str] = Field(default_factory=list)
    mitigation: str = ""


class AttackStep(BaseModel):
    order: int
    resource_id: str
    service: str
    action: str
    description: str


AttackChain.model_rebuild()


class ScanResult(BaseModel):
    scan_id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    mode: Literal["single", "organization"] = "single"
    accounts: list[str] = Field(default_factory=list)
    regions: list[str] = Field(default_factory=list)
    services: list[str] = Field(default_factory=list)
    standards: list[str] = Field(default_factory=list)
    resources: list[Resource] = Field(default_factory=list)
    findings: list[Finding] = Field(default_factory=list)
    attack_chains: list[AttackChain] = Field(default_factory=list)
    started_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    completed_at: datetime | None = None
    status: Literal["pending", "running", "completed", "failed"] = "pending"
    error_message: str | None = None
