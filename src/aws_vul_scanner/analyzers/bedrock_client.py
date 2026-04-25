from __future__ import annotations

import asyncio
import json
import logging
from typing import Any

import boto3
import structlog
from botocore.exceptions import ClientError

from aws_vul_scanner.config import Settings
from aws_vul_scanner.exceptions import BedrockError

logger: structlog.stdlib.BoundLogger = structlog.get_logger(__name__)


class BedrockClient:
    """Thin async wrapper around the Amazon Bedrock Runtime ``invoke_model`` API.

    Uses the Anthropic Claude Messages API format expected by Bedrock's
    ``anthropic.claude-*`` model family.  Retries on ``ThrottlingException``
    with exponential back-off.
    """

    _MAX_RETRIES = 3
    _BASE_DELAY_S = 2.0  # seconds before first retry (doubled each attempt)
    _MAX_TOKENS = 4096

    def __init__(self, settings: Settings) -> None:
        self._model_id = settings.bedrock_model_id
        from botocore.config import Config
        self._client = boto3.client(
            "bedrock-runtime",
            region_name=settings.bedrock_region,
            config=Config(
                read_timeout=120,
                connect_timeout=10,
                retries={"max_attempts": 0},  # we handle retries ourselves
            ),
        )

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    async def invoke(self, prompt: str, system: str) -> str:
        """Send *prompt* to the model with *system* instructions.

        Returns the text content of the first ``assistant`` response block.
        """
        body = self._build_request_body(prompt, system)
        response_body = await self._invoke_with_retry(body)
        return self._extract_text(response_body)

    # ------------------------------------------------------------------
    # Internals
    # ------------------------------------------------------------------

    def _build_request_body(self, prompt: str, system: str) -> dict[str, Any]:
        """Build the Anthropic Messages API request body for Bedrock."""
        return {
            "anthropic_version": "bedrock-2023-05-31",
            "max_tokens": self._MAX_TOKENS,
            "system": system,
            "messages": [
                {"role": "user", "content": prompt},
            ],
        }

    async def _invoke_with_retry(self, body: dict[str, Any]) -> dict[str, Any]:
        """Invoke the model with exponential back-off on throttling errors."""
        last_error: Exception | None = None
        for attempt in range(self._MAX_RETRIES + 1):
            try:
                return await self._call_model(body)
            except ClientError as exc:
                error_code = exc.response["Error"]["Code"]
                if error_code in (
                    "ThrottlingException",
                    "ModelTimeoutException",
                    "ServiceUnavailableException",
                ):
                    last_error = exc
                    if attempt < self._MAX_RETRIES:
                        delay = self._BASE_DELAY_S * (2 ** attempt)
                        logger.warning(
                            "bedrock_throttled",
                            attempt=attempt + 1,
                            delay_s=delay,
                            error_code=error_code,
                        )
                        await asyncio.sleep(delay)
                        continue
                raise BedrockError(
                    f"Bedrock API error: {error_code} - {exc}",
                    model_id=self._model_id,
                ) from exc
            except Exception as exc:
                raise BedrockError(
                    f"Unexpected error invoking Bedrock: {exc}",
                    model_id=self._model_id,
                ) from exc

        # Should only reach here after exhausting retries on throttle
        raise BedrockError(
            f"Bedrock invocation failed after {self._MAX_RETRIES + 1} attempts",
            model_id=self._model_id,
        ) from last_error

    async def _call_model(self, body: dict[str, Any]) -> dict[str, Any]:
        """Run the synchronous ``invoke_model`` call in a thread executor."""
        loop = asyncio.get_running_loop()
        response = await loop.run_in_executor(
            None,
            lambda: self._client.invoke_model(
                modelId=self._model_id,
                contentType="application/json",
                accept="application/json",
                body=json.dumps(body),
            ),
        )
        return json.loads(response["body"].read())

    @staticmethod
    def _extract_text(response_body: dict[str, Any]) -> str:
        """Pull the assistant text out of the Claude Messages API response."""
        content = response_body.get("content", [])
        parts: list[str] = []
        for block in content:
            if block.get("type") == "text":
                parts.append(block["text"])
        if not parts:
            raise BedrockError("Bedrock response contained no text content")
        return "\n".join(parts)
