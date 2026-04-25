from __future__ import annotations

import json
import re
import uuid
from typing import Any

import structlog

from aws_vul_scanner.analyzers.bedrock_client import BedrockClient
from aws_vul_scanner.analyzers.prompt_templates import PromptBuilder
from aws_vul_scanner.config import Settings
from aws_vul_scanner.exceptions import AnalyzerError
from aws_vul_scanner.models import (
    AttackChain,
    AttackStep,
    Finding,
    Resource,
    SeverityLevel,
)
from aws_vul_scanner.utils.rate_limiter import RateLimiter

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class AttackChainAnalyzer:
    """Correlates findings across resources to discover multi-step attack chains.

    Findings and resources are grouped by ``account_id`` and sent to Bedrock
    for cross-resource correlation.  The LLM identifies privilege-escalation,
    lateral-movement, data-exfiltration, and persistence paths.
    """

    def __init__(self, settings: Settings) -> None:
        self._settings = settings
        self._client = BedrockClient(settings)
        self._prompt_builder = PromptBuilder()
        self._rate_limiter = RateLimiter(max_concurrent=settings.max_concurrent_bedrock)

    async def analyze(
        self,
        findings: list[Finding],
        resources: list[Resource],
    ) -> list[AttackChain]:
        """Identify attack chains from *findings* correlated with *resources*."""
        if not findings:
            return []

        groups = self._group_by_account(findings, resources)
        logger.info(
            "attack_chain_analysis_started",
            accounts=len(groups),
            total_findings=len(findings),
        )

        async def _analyze_account(
            payload: tuple[str, list[Finding], list[Resource]],
        ) -> list[AttackChain]:
            account_id, acct_findings, acct_resources = payload
            return await self._analyze_account(account_id, acct_findings, acct_resources)

        payloads = [
            (acct_id, acct_findings, acct_resources)
            for acct_id, (acct_findings, acct_resources) in groups.items()
        ]

        results = await self._rate_limiter.map(_analyze_account, payloads)

        chains: list[AttackChain] = []
        for account_chains in results:
            chains.extend(account_chains)

        logger.info("attack_chain_analysis_completed", chains=len(chains))
        return chains

    # ------------------------------------------------------------------
    # Grouping
    # ------------------------------------------------------------------

    @staticmethod
    def _group_by_account(
        findings: list[Finding],
        resources: list[Resource],
    ) -> dict[str, tuple[list[Finding], list[Resource]]]:
        """Group findings and resources by account_id."""
        groups: dict[str, tuple[list[Finding], list[Resource]]] = {}

        for f in findings:
            acct = f.account_id
            if acct not in groups:
                groups[acct] = ([], [])
            groups[acct][0].append(f)

        for r in resources:
            acct = r.account_id
            if acct not in groups:
                groups[acct] = ([], [])
            groups[acct][1].append(r)

        return groups

    # ------------------------------------------------------------------
    # Per-account analysis
    # ------------------------------------------------------------------

    async def _analyze_account(
        self,
        account_id: str,
        findings: list[Finding],
        resources: list[Resource],
    ) -> list[AttackChain]:
        system, user = self._prompt_builder.build_attack_chain_prompt(
            findings, resources
        )

        try:
            raw = await self._client.invoke(user, system)
        except Exception:
            logger.exception(
                "attack_chain_analysis_failed",
                account_id=account_id,
            )
            return []

        return self._parse_chains(raw, account_id)

    # ------------------------------------------------------------------
    # Response parsing
    # ------------------------------------------------------------------

    def _parse_chains(self, raw: str, default_account_id: str) -> list[AttackChain]:
        data = self._extract_json_array(raw)
        if data is None:
            logger.warning("unparseable_attack_chain_response", raw_snippet=raw[:500])
            return []

        chains: list[AttackChain] = []
        for item in data:
            try:
                chain = self._item_to_chain(item, default_account_id)
                chains.append(chain)
            except Exception:
                logger.warning("chain_parse_error", item=item, exc_info=True)
        return chains

    @staticmethod
    def _extract_json_array(text: str) -> list[dict[str, Any]] | None:
        """Best-effort extraction of a JSON array from LLM output."""
        stripped = text.strip()
        if stripped.startswith("["):
            try:
                return json.loads(stripped)
            except json.JSONDecodeError:
                pass

        # Markdown code fence (greedy multi-line)
        fence_match = re.search(r"```(?:json)?\s*([\s\S]*?)\s*```", text, re.DOTALL)
        if fence_match:
            candidate = fence_match.group(1).strip()
            if candidate.startswith("["):
                try:
                    return json.loads(candidate)
                except json.JSONDecodeError:
                    pass

        # Bracket-depth tracking to find matching [ ... ]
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
    def _item_to_chain(
        item: dict[str, Any],
        default_account_id: str,
    ) -> AttackChain:
        severity_raw = str(item.get("severity", "HIGH")).upper()
        try:
            severity = SeverityLevel(severity_raw)
        except ValueError:
            severity = SeverityLevel.HIGH

        raw_steps = item.get("steps", [])
        steps: list[AttackStep] = []
        for s in raw_steps:
            steps.append(
                AttackStep(
                    order=int(s.get("order", len(steps) + 1)),
                    resource_id=str(s.get("resource_id", "")),
                    service=str(s.get("service", "")),
                    action=str(s.get("action", "")),
                    description=str(s.get("description", "")),
                )
            )

        return AttackChain(
            chain_id=str(uuid.uuid4()),
            account_id=str(item.get("account_id", default_account_id)),
            title=str(item.get("title", "")),
            description=str(item.get("description", "")),
            severity=severity,
            steps=steps,
            affected_resources=item.get("affected_resources", []),
            mitigation=str(item.get("mitigation", "")),
        )
