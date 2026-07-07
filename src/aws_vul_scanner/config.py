from __future__ import annotations

from pydantic import Field
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    model_config = {"env_prefix": "SCANNER_"}

    aws_profile: str | None = Field(default=None, alias="AWS_PROFILE")
    aws_region: str = Field(default="ap-northeast-2", alias="AWS_REGION")

    mode: str = "single"
    org_role_name: str = "OrganizationAccountAccessRole"
    bedrock_model_id: str = "anthropic.claude-sonnet-4-20250514-v1:0"
    bedrock_region: str = "us-east-1"
    s3_bucket: str = ""
    s3_prefix: str = "scans"
    standards: str = "well_architected,owasp,cis,nist,csa,offensive"
    max_concurrent_bedrock: int = 10
    log_level: str = "INFO"

    # Comma-separated service keys to skip (e.g. "iam,vpc")
    exclude_services: str = ""
    # Comma-separated service:resource_type filters to skip (e.g. "iam:role,ec2:subnet")
    exclude_resource_types: str = ""

    # Deterministic attack-path graph engine (offline, no Bedrock cost).
    enable_graph_engine: bool = True
    # LLM-based attack-chain correlation (Bedrock; complements the graph engine).
    enable_llm_chains: bool = True

    @property
    def standards_list(self) -> list[str]:
        return [s.strip() for s in self.standards.split(",") if s.strip()]

    @property
    def exclude_services_list(self) -> list[str]:
        return [s.strip() for s in self.exclude_services.split(",") if s.strip()]

    @property
    def exclude_resource_types_list(self) -> list[str]:
        """List of 'service:resource_type' strings to exclude from analysis."""
        return [s.strip() for s in self.exclude_resource_types.split(",") if s.strip()]
