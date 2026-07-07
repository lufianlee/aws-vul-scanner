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

    # --- Deterministic graph-engine enrichment (optional; defaults keep
    # backward compatibility with the LLM-only chain producer). ---
    source: Literal["deterministic", "llm"] = "llm"
    # 0.0-1.0. Deterministic chains are proven from configuration, so they
    # carry high confidence; LLM chains default to a lower prior.
    confidence: float = 0.5
    # Stable identity of the path so re-scans can dedupe / diff.
    fingerprint: str | None = None
    # Where the attacker starts (e.g. "internet", an external principal ARN).
    entry_point: str | None = None
    # Terminal objective category: privilege_escalation, data_exfiltration,
    # lateral_movement, persistence, cross_account.
    objective: str | None = None
    # MITRE ATT&CK Cloud technique IDs touched by the chain (e.g. "T1078.004").
    mitre_techniques: list[str] = Field(default_factory=list)
    # ARNs an attacker gains control of / can read once the chain completes.
    blast_radius: list[str] = Field(default_factory=list)


class AttackStep(BaseModel):
    order: int
    resource_id: str
    service: str
    action: str
    description: str

    # --- Deterministic graph-engine enrichment (optional). ---
    # Named technique for this hop (e.g. "iam:CreatePolicyVersion privesc").
    technique: str | None = None
    # The concrete IAM action / edge type that makes this hop possible.
    permission: str | None = None
    # MITRE ATT&CK technique for this hop.
    mitre: str | None = None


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
