from __future__ import annotations

import asyncio
import json
import re
import time
import uuid
from collections import Counter
from itertools import islice
from typing import Any

import structlog

from aws_vul_scanner.analyzers.bedrock_client import BedrockClient
from aws_vul_scanner.analyzers.prompt_templates import PromptBuilder
from aws_vul_scanner.analyzers.standards import get_standards
from aws_vul_scanner.config import Settings
from aws_vul_scanner.models import Finding, Resource, SeverityLevel
from aws_vul_scanner.utils.rate_limiter import RateLimiter

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

# Small batches → shorter prompts → faster LLM response → more parallelism
_BATCH_SIZE = 5

# IAM path prefixes that are entirely AWS-managed (no customer control)
_SLR_PATHS = ("/aws-service-role/", "/aws-reserved/")
# Role/policy name prefixes that indicate AWS-created resources
_AWS_NAME_PREFIXES = ("AWSServiceRole", "aws-service-role")
# AWS managed policy ARN prefix (::aws: account)
_AWS_POLICY_ARN_PREFIX = "arn:aws:iam::aws:policy/"


def _filter_resources(
    resources: list[Resource],
    exclude_services: list[str] | None = None,
    exclude_resource_types: list[str] | None = None,
) -> list[Resource]:
    """Keep only customer-created resources with actionable security value.

    Args:
        resources: full list of collected resources
        exclude_services: service keys to drop entirely (e.g. ["iam"])
        exclude_resource_types: "service:resource_type" pairs to drop (e.g. ["iam:role"])

    Always filters out:
    - Resources with empty resource_id
    - AWS service-linked roles (Path starts with /aws-service-role/)
    - AWS reserved roles (Path starts with /aws-reserved/)
    - Roles/policies whose names start with AWSServiceRole / aws-service-role
    - AWS managed policies (ARN starts with arn:aws:iam::aws:policy/)
    """
    exclude_services = set(exclude_services or [])
    exclude_rt_set = set(exclude_resource_types or [])

    out = []
    for r in resources:
        if not r.resource_id:
            continue
        # User-specified exclusions
        if r.service in exclude_services:
            continue
        if f"{r.service}:{r.resource_type}" in exclude_rt_set:
            continue
        # AWS-managed IAM noise
        if r.service == "iam":
            path = r.configuration.get("Path", "/")
            name = r.resource_name or ""
            rid = r.resource_id or ""
            if any(path.startswith(p) for p in _SLR_PATHS):
                continue
            if any(name.startswith(p) for p in _AWS_NAME_PREFIXES):
                continue
            if r.resource_type == "policy" and rid.startswith(_AWS_POLICY_ARN_PREFIX):
                continue
        out.append(r)
    return out


class ResourceAnalyzer:
    """Sends resource batches to Bedrock concurrently across ALL services.

    All batches for all services are dispatched simultaneously (bounded by
    ``max_concurrent_bedrock`` semaphore), so there is no sequential
    per-service waiting.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client = BedrockClient(settings)
        self._prompt_builder = PromptBuilder()
        self._rate_limiter = RateLimiter(max_concurrent=settings.max_concurrent_bedrock)
        self._standards = get_standards(settings.standards_list)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def analyze(self, resources: list[Resource]) -> list[Finding]:
        """Analyze a list of resources (any mix of services) fully concurrently.

        Honours ``exclude_services`` and ``exclude_resource_types`` from Settings.
        """
        if not resources:
            return []
        filtered = _filter_resources(
            resources,
            exclude_services=self._settings.exclude_services_list,
            exclude_resource_types=self._settings.exclude_resource_types_list,
        )
        return await self._run_batches(filtered)

    async def analyze_all(self, resources: list[Resource]) -> list[Finding]:
        """Same as :meth:`analyze` but named explicitly for the all-services path."""
        return await self.analyze(resources)

    # ------------------------------------------------------------------
    # Internal
    # ------------------------------------------------------------------

    async def _run_batches(self, resources: list[Resource]) -> list[Finding]:
        # Group by service so same-service resources share a prompt context
        by_service: dict[str, list[Resource]] = {}
        for r in resources:
            by_service.setdefault(r.service, []).append(r)

        # Build ALL batches for ALL services at once
        all_batches: list[list[Resource]] = []
        for svc_resources in by_service.values():
            it = iter(svc_resources)
            while chunk := list(islice(it, _BATCH_SIZE)):
                all_batches.append(chunk)

        total = len(all_batches)
        svc_counts = {s: len(v) for s, v in by_service.items()}
        logger.info(
            "analysis_started",
            services=list(svc_counts.keys()),
            resources=len(resources),
            batches=total,
            concurrency=self._settings.max_concurrent_bedrock,
        )
        t0 = time.monotonic()

        # Shared semaphore across ALL batches simultaneously
        sem = asyncio.Semaphore(self._settings.max_concurrent_bedrock)
        completed = 0

        async def bounded(batch: list[Resource]) -> list[Finding]:
            nonlocal completed
            async with sem:
                result = await self._analyze_batch(batch)
                completed += 1
                if completed % 5 == 0 or completed == total:
                    elapsed = time.monotonic() - t0
                    logger.info(
                        "progress",
                        done=completed,
                        total=total,
                        elapsed_s=round(elapsed, 1),
                    )
                return result

        results = await asyncio.gather(*[bounded(b) for b in all_batches])

        findings: list[Finding] = []
        for batch_findings in results:
            findings.extend(batch_findings)

        elapsed = time.monotonic() - t0
        sev_summary = dict(Counter(f.severity.value for f in findings))
        logger.info(
            "analysis_completed",
            findings=len(findings),
            elapsed_s=round(elapsed, 1),
            severity=sev_summary,
        )
        return findings

    async def _analyze_batch(self, batch: list[Resource]) -> list[Finding]:
        system, user = self._prompt_builder.build_analysis_prompt(
            batch, self._standards
        )
        try:
            raw = await self._client.invoke(user, system)
        except Exception:
            logger.exception("batch_failed", resources=[r.resource_id for r in batch])
            return []
        return self._parse_findings(raw, batch)

    # ------------------------------------------------------------------
    # Response parsing
    # ------------------------------------------------------------------

    def _parse_findings(self, raw: str, batch: list[Resource]) -> list[Finding]:
        data = self._extract_json_array(raw)
        if data is None:
            logger.warning("unparseable_response", raw_snippet=raw[:300])
            return []

        resource_map = {r.resource_id: r for r in batch}
        findings: list[Finding] = []
        for item in data:
            try:
                findings.append(self._item_to_finding(item, resource_map))
            except Exception:
                logger.warning("finding_parse_error", item=item)
        return findings

    @staticmethod
    def _extract_json_array(text: str) -> list[dict[str, Any]] | None:
        # Strategy 1: bare JSON array
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                pass

        # Strategy 2: markdown code fence (multi-line)
        m = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.DOTALL)
        if m:
            candidate = m.group(1).strip()
            if candidate.startswith("["):
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    pass

        # Strategy 3: bracket-depth matching
        start = text.find("[")
        if start != -1:
            depth = 0
            for i, ch in enumerate(text[start:], start):
                if ch == "[":
                    depth += 1
                elif ch == "]":
                    depth -= 1
                    if depth == 0:
                        try:
                            return json.loads(text[start : i + 1])
                        except json.JSONDecodeError:
                            break
        return None

    @staticmethod
    def _item_to_finding(item: dict[str, Any], resource_map: dict[str, Resource]) -> Finding:
        resource_id = str(item.get("resource_id", ""))
        ref = resource_map.get(resource_id)
        severity_raw = str(item.get("severity", "INFO")).upper()
        try:
            severity = SeverityLevel(severity_raw)
        except ValueError:
            severity = SeverityLevel.INFO

        return Finding(
            finding_id=str(uuid.uuid4()),
            resource_id=resource_id,
            account_id=str(item.get("account_id", ref.account_id if ref else "")),
            region=str(item.get("region", ref.region if ref else "")),
            service=str(item.get("service", ref.service if ref else "")),
            severity=severity,
            title=str(item.get("title", "")),
            description=str(item.get("description", "")),
            standards=item.get("standards", []),
            recommendation=str(item.get("recommendation", "")),
            attack_vector=item.get("attack_vector"),
            evidence=item.get("evidence", {}),
        )
