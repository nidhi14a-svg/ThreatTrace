import json
import logging

import httpx

from app.ai.prompts import SYSTEM_PROMPT, build_user_payload
from app.core.config import settings
from app.core.security import clamp_text, redact_text
from app.schemas.finding import Finding

logger = logging.getLogger(__name__)

_service: "AIService | None" = None
SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


class AIService:
    """Explain findings that already exist. Never adds findings."""

    def __init__(self, transport: httpx.AsyncBaseTransport | httpx.BaseTransport | None = None) -> None:
        self._transport = transport

    async def explain(self, findings: list[Finding]) -> tuple[list[Finding], str]:
        if not findings:
            return findings, "skipped_no_findings"
        if not settings.ai_enabled:
            return findings, "disabled"
        if not settings.resolved_ai_api_key:
            logger.info("AI explanation skipped because AI_API_KEY is not configured")
            return findings, "skipped_missing_key"

        selected = sorted(findings, key=lambda finding: SEVERITY_ORDER.get(finding.severity, 9))
        selected = selected[: max(1, settings.max_ai_findings)]
        limited = len(selected) < len(findings)
        try:
            raw_results = await self._request(selected)
        except httpx.TimeoutException:
            logger.error("AI provider timed out")
            return findings, "timeout"
        except httpx.HTTPError as exc:
            logger.error("AI provider request failed: %s", type(exc).__name__)
            return findings, "provider_error"
        except Exception as exc:
            logger.error("AI explanation failed: %s", type(exc).__name__)
            return findings, "provider_error"

        if raw_results is None:
            return findings, "provider_error"
        updated = _apply_explanations(findings, raw_results)
        if limited:
            return updated, "completed_partial"
        return updated, "completed"

    async def _request(self, findings: list[Finding]) -> list[dict] | None:
        url = settings.ai_base_url.rstrip("/") + "/chat/completions"
        body = {
            "model": settings.resolved_ai_model,
            "temperature": 0,
            "max_tokens": 1600,
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": build_user_payload([finding.model_dump() for finding in findings])},
            ],
        }
        headers = {
            "Authorization": f"Bearer {settings.resolved_ai_api_key}",
            "Content-Type": "application/json",
        }
        timeout = httpx.Timeout(settings.ai_timeout_seconds)
        async with httpx.AsyncClient(timeout=timeout, transport=self._transport) as client:
            response = await client.post(url, json=body, headers=headers)
        if response.status_code >= 400:
            logger.error("AI provider returned status %s", response.status_code)
            return None
        return _parse_provider_body(response.json())


def get_ai_service() -> AIService:
    global _service
    if _service is None:
        _service = AIService()
    return _service


def set_ai_service(service: AIService | None) -> None:
    global _service
    _service = service


def _parse_provider_body(payload: object) -> list[dict] | None:
    if not isinstance(payload, dict):
        return None
    choices = payload.get("choices")
    if not isinstance(choices, list) or not choices:
        return None
    message = choices[0].get("message") if isinstance(choices[0], dict) else None
    if not isinstance(message, dict):
        return None
    content = message.get("content")
    parsed = _decode_content(content)
    if not isinstance(parsed, dict):
        return None
    results = parsed.get("results")
    if not isinstance(results, list):
        return None
    return [item for item in results if isinstance(item, dict)]


def _decode_content(content: object) -> dict | None:
    if isinstance(content, dict):
        return content
    if not isinstance(content, str):
        return None
    text = content.strip()
    if text.startswith("```"):
        text = text.strip("`")
        if text.lower().startswith("json"):
            text = text[4:]
        text = text.strip()
    try:
        decoded = json.loads(text)
    except json.JSONDecodeError:
        return None
    return decoded if isinstance(decoded, dict) else None


def _apply_explanations(findings: list[Finding], results: list[dict]) -> list[Finding]:
    allowed = {finding.id: finding for finding in findings}
    explanations: dict[str, dict] = {}
    for result in results:
        finding_id = str(result.get("id") or "")
        if finding_id in allowed and finding_id not in explanations:
            explanations[finding_id] = result
    updated: list[Finding] = []
    for finding in findings:
        result = explanations.get(finding.id)
        if result is None:
            updated.append(finding)
            continue
        explanation = _clean_narrative(result.get("explanation")) or finding.explanation
        recommendation = _clean_narrative(result.get("recommendation")) or finding.recommendation
        updated.append(finding.model_copy(update={"explanation": explanation, "recommendation": recommendation}))
    return updated


def _clean_narrative(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    text = clamp_text(redact_text(value.strip()), 2000)
    return text or None
