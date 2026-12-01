"""
Prompt templates and formatting utilities for sanitized AI security analysis.

Enforces the AI context boundary: external LLMs receive only pre-sanitized,
bounded finding metadata, never raw source files or repository trees.
"""

from collections.abc import Sequence
import json
from typing import TYPE_CHECKING, Any

from app.core.security import clamp_text, redact_text
from app.scanners.base_scanner import BaseScanner

if TYPE_CHECKING:
    from app.ai.ai_service import AIFindingContext

SYSTEM_PROMPT: str = (
    "You are an expert Application Security and Code Audit Assistant working on Thread Trace. "
    "Your objective is to provide concise, technical explanations and actionable remediation steps "
    "for security findings that a scanner has already reported. "
    "You must rely strictly on the provided sanitized finding metadata in the user message. "
    "Do not invent or hallucinate vulnerabilities, files, rules, line numbers, or context outside the provided finding. "
    "Do not ask for or assume source code, and do not repeat secrets; evidence is already redacted. "
    "Return JSON with this shape and no other ids: "
    '{"results":[{"id":"<finding id>","explanation":"<why this reported finding matters>",'
    '"recommendation":"<how to address this reported finding>"}]}'
)


def format_finding_prompt(context: "AIFindingContext") -> str:
    """
    Format sanitized finding context into a structured, bounded prompt for the AI model.

    Args:
        context: Validated AIFindingContext containing strictly bounded finding metadata.

    Returns:
        str: Structured prompt string containing only sanitized finding attributes.
    """
    line_str = f"Line {context.line}" if context.line is not None else "Manifest / File-level"
    return (
        f"Vulnerability Title: {context.title}\n"
        f"Security Domain: {context.domain}\n"
        f"Scanner Rule ID: {context.rule_id}\n"
        f"Severity: {context.severity.upper()}\n"
        f"Location: {context.file} ({line_str})\n"
        f"Confidence: {context.confidence.upper()}\n\n"
        f"Code Context / Evidence:\n"
        f"```\n{context.evidence}\n```\n\n"
        f"Instructions:\n"
        f"1. Explain the underlying security risk and potential exploit scenario in 2-3 sentences.\n"
        f"2. Provide concrete, actionable remediation guidance with code examples where applicable."
    )


def build_user_payload(findings: Sequence[dict[str, Any] | "AIFindingContext"]) -> str:
    """Build the only content sent to the provider using sanitized, bounded finding fields."""
    payload: list[dict[str, Any]] = []
    for finding in findings:
        data = finding.model_dump() if hasattr(finding, "model_dump") else dict(finding)
        raw_evidence = str(data.get("evidence") or "").replace("\x00", "")
        sanitized_evidence = redact_text(BaseScanner.redact_evidence(raw_evidence))
        bounded_evidence = BaseScanner.bound_evidence(sanitized_evidence, max_chars=1000)

        raw_title = str(data.get("title") or data.get("rule_id") or "")
        safe_title = clamp_text(redact_text(raw_title), 200) if raw_title else ""

        entry: dict[str, Any] = {
            "id": data.get("id") or data.get("finding_id"),
            "scanner": data.get("scanner") or data.get("tool"),
            "domain": data.get("domain"),
            "rule_id": data.get("rule_id"),
            "title": safe_title,
            "severity": data.get("severity"),
            "file": data.get("file"),
            "line": data.get("line"),
            "confidence": data.get("confidence"),
            "evidence": bounded_evidence,
        }
        payload.append(entry)
    return json.dumps({"findings": payload}, ensure_ascii=True)
