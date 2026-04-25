from __future__ import annotations

from pathlib import Path
from typing import Any

import structlog
from jinja2 import Environment, FileSystemLoader, TemplateNotFound

from aws_vul_scanner.analyzers.standards import SecurityStandard
from aws_vul_scanner.models import Finding, Resource

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)

# ---------------------------------------------------------------
# Resolve the templates/prompts directory.
# The directory lives at the repository root, not inside the package, so we
# walk upward from this file to find it.  If the directory cannot be located
# (e.g. installed as a wheel without the templates), the builder falls back
# to hard-coded inline defaults.
# ---------------------------------------------------------------

_TEMPLATES_DIR: Path | None = None
for _candidate in (
    Path(__file__).resolve().parents[3] / "templates" / "prompts",  # repo layout
    Path.cwd() / "templates" / "prompts",
):
    if _candidate.is_dir():
        _TEMPLATES_DIR = _candidate
        break


# ------------------------------------------------------------------
# Inline fallback templates (minimal versions used only when Jinja2
# template files are not found on disk).
# ------------------------------------------------------------------

_FALLBACK_BASE_ANALYSIS = """\
You are an expert AWS security auditor. Analyze the provided AWS resource
configurations for security vulnerabilities, misconfigurations, and compliance
violations.

For each finding return a JSON object with these exact fields:
resource_id, account_id, region, service, severity (CRITICAL|HIGH|MEDIUM|LOW|INFO),
title, description, standards (list of control IDs), recommendation, attack_vector,
evidence (object with current_value, expected_value, resource_name).

Return ONLY a JSON array of findings. No markdown fences.
"""

_FALLBACK_ATTACK_CHAIN = """\
You are an expert AWS red team operator. Given the security findings and resource
configurations, identify multi-step attack chains.

Return a JSON array where each element has:
account_id, title, description, severity (CRITICAL|HIGH|MEDIUM|LOW),
steps (array of {order, resource_id, service, action, description}),
affected_resources (list of resource_ids), mitigation.

Return ONLY the JSON array. No markdown fences. If no chains exist return [].
"""


class PromptBuilder:
    """Builds system and user prompts for the Bedrock-based security analysis.

    Loads Jinja2 templates from ``templates/prompts/``.  If a template file
    cannot be found, a minimal inline fallback is used instead so that the
    scanner remains functional without the template directory.
    """

    def __init__(self) -> None:
        self._env: Environment | None = None
        if _TEMPLATES_DIR is not None:
            self._env = Environment(
                loader=FileSystemLoader(str(_TEMPLATES_DIR)),
                autoescape=False,
                keep_trailing_newline=True,
            )
            logger.debug("prompt_templates_loaded", path=str(_TEMPLATES_DIR))
        else:
            logger.warning(
                "prompt_templates_dir_not_found",
                msg="Falling back to inline default prompts",
            )

    # ------------------------------------------------------------------
    # Public helpers
    # ------------------------------------------------------------------

    def build_analysis_prompt(
        self,
        resources: list[Resource],
        standards: list[SecurityStandard],
    ) -> tuple[str, str]:
        """Return ``(system_prompt, user_prompt)`` for resource analysis."""
        system = self._render_analysis_system(standards)
        user = self._render_analysis_user(resources)
        return system, user

    def build_attack_chain_prompt(
        self,
        findings: list[Finding],
        resources: list[Resource],
    ) -> tuple[str, str]:
        """Return ``(system_prompt, user_prompt)`` for attack-chain analysis."""
        system = self._render_attack_chain_system()
        user = self._render_attack_chain_user(findings, resources)
        return system, user

    # ------------------------------------------------------------------
    # System prompt rendering
    # ------------------------------------------------------------------

    def _render_analysis_system(self, standards: list[SecurityStandard]) -> str:
        """Render the base analysis system prompt, including per-standard addenda."""
        base = self._render_template(
            "base_analysis.j2",
            fallback=_FALLBACK_BASE_ANALYSIS,
            standards=standards,
        )

        # Append individual standard templates (well_architected.j2, cis.j2, etc.)
        addenda: list[str] = []
        for std in standards:
            tpl_name = f"{std.key.value}.j2"
            rendered = self._try_render_template(tpl_name)
            if rendered is not None:
                addenda.append(rendered)

        if addenda:
            return base + "\n\n" + "\n\n".join(addenda)
        return base

    def _render_attack_chain_system(self) -> str:
        return self._render_template(
            "attack_chain.j2",
            fallback=_FALLBACK_ATTACK_CHAIN,
        )

    # ------------------------------------------------------------------
    # User prompt rendering
    # ------------------------------------------------------------------

    def _render_analysis_user(self, resources: list[Resource]) -> str:
        """Serialize resources into the user prompt."""
        parts: list[str] = ["Analyze the following AWS resource configurations:\n"]
        for idx, res in enumerate(resources, 1):
            parts.append(
                f"### Resource {idx}: {res.service}/{res.resource_type} "
                f"({res.resource_id})\n"
                f"- Account: {res.account_id}\n"
                f"- Region: {res.region}\n"
                f"- Name: {res.resource_name or '(unnamed)'}\n"
                f"- Tags: {res.tags}\n"
                f"- Configuration:\n```json\n"
                f"{_compact_json(res.configuration)}\n```\n"
            )
        return "\n".join(parts)

    def _render_attack_chain_user(
        self,
        findings: list[Finding],
        resources: list[Resource],
    ) -> str:
        parts: list[str] = []

        # --- findings section ---
        parts.append("## Security Findings\n")
        for idx, f in enumerate(findings, 1):
            parts.append(
                f"### Finding {idx}: [{f.severity.value}] {f.title}\n"
                f"- Resource: {f.resource_id} ({f.service})\n"
                f"- Account: {f.account_id}, Region: {f.region}\n"
                f"- Description: {f.description}\n"
                f"- Standards: {', '.join(f.standards)}\n"
                f"- Attack vector: {f.attack_vector or 'N/A'}\n"
            )

        # --- resources section ---
        parts.append("\n## Resource Configurations\n")
        for idx, res in enumerate(resources, 1):
            parts.append(
                f"### Resource {idx}: {res.service}/{res.resource_type} "
                f"({res.resource_id})\n"
                f"- Account: {res.account_id}, Region: {res.region}\n"
                f"- Configuration:\n```json\n"
                f"{_compact_json(res.configuration)}\n```\n"
            )

        return "\n".join(parts)

    # ------------------------------------------------------------------
    # Template rendering helpers
    # ------------------------------------------------------------------

    def _render_template(
        self,
        name: str,
        fallback: str,
        **kwargs: Any,
    ) -> str:
        """Render a Jinja2 template by *name*, falling back to *fallback* string."""
        if self._env is not None:
            try:
                tpl = self._env.get_template(name)
                return tpl.render(**kwargs)
            except TemplateNotFound:
                logger.warning("template_not_found", template=name)
        return fallback

    def _try_render_template(self, name: str, **kwargs: Any) -> str | None:
        """Render a template if it exists; return ``None`` otherwise."""
        if self._env is not None:
            try:
                tpl = self._env.get_template(name)
                return tpl.render(**kwargs)
            except TemplateNotFound:
                pass
        return None


# ------------------------------------------------------------------
# Utility
# ------------------------------------------------------------------

def _compact_json(data: dict[str, Any]) -> str:
    """Serialize a dict to indented JSON, truncating very large values."""
    import json

    text = json.dumps(data, indent=2, default=str)
    # Truncate extremely large configs to stay within token budgets
    max_chars = 8_000
    if len(text) > max_chars:
        return text[:max_chars] + "\n... (truncated)"
    return text
