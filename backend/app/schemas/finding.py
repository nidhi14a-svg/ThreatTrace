from typing import Literal

from pydantic import BaseModel, field_validator, model_validator

from app.core.security import clamp_text, redact_text

DOMAIN_DISPLAY_MAP = {
    "SECRETS MANAGEMENT": ("Secrets & Sensitive Information Management", "secrets"),
    "WEB APP SECURITY": ("Code Security", "Web Application Security", "General Security", "injection", "input_validation", "other"),
    "DEPENDENCY CVE VULNERABILITIES": ("Dependency Security", "Dependency & Configuration Security", "dependencies", "configuration"),
    "NETWORK & TLS PROTOCOLS": ("Network Security", "Network & Communication Security", "cryptography", "logging"),
    "AUTHENTICATION & ACCESS": ("Authentication", "Authentication & Access Control", "authentication", "authorization"),
}
_DOMAIN_ALIASES = {
    alias.casefold(): label for label, aliases in DOMAIN_DISPLAY_MAP.items() for alias in (label, *aliases)
}


def canonical_domain(domain: str) -> str:
    return _DOMAIN_ALIASES.get(domain.casefold(), domain)


FindingSeverity = Literal["critical", "high", "medium", "low"]
FindingConfidence = Literal["low", "medium", "high"]


def _normalize_cwe_value(value: object) -> str | None:
    """Normalize genuinely provided CWE metadata without fabricating missing values."""
    if value is None or isinstance(value, bool):
        return None
    if isinstance(value, int):
        return f"CWE-{value}" if value > 0 else None
    if isinstance(value, dict):
        return _normalize_cwe_value(value.get("id") or value.get("cwe_id") or value.get("cwe"))
    if isinstance(value, (list, tuple)):
        for item in value:
            normalized = _normalize_cwe_value(item)
            if normalized:
                return normalized
        return None
    text = str(value).strip()
    if not text:
        return None
    if text.isdigit():
        num = int(text)
        return f"CWE-{num}" if num > 0 else None
    return clamp_text(redact_text(text), 120) or None


class Finding(BaseModel):
    id: str
    domain: str
    rule_id: str
    title: str
    severity: FindingSeverity
    file: str
    line: int | None = None
    evidence: str
    confidence: FindingConfidence
    explanation: str | None = None
    recommendation: str | None = None
    tool: str
    scanner: str | None = None
    raw_category: str | None = None
    cwe: str | None = None

    @field_validator("domain", mode="before")
    @classmethod
    def validate_domain(cls, value: object) -> str:
        if value is None:
            raise ValueError("domain must be a non-empty string")
        text = str(value).strip()
        if not text:
            raise ValueError("domain must be a non-empty string")
        return text[:120]

    @field_validator("raw_category", mode="before")
    @classmethod
    def normalize_raw_category(cls, value: object) -> str | None:
        if value is None:
            return None
        text = str(value).strip()
        return text[:120] if text else None

    @field_validator("cwe", mode="before")
    @classmethod
    def normalize_cwe(cls, value: object) -> str | None:
        return _normalize_cwe_value(value)

    @model_validator(mode="after")
    def mirror_scanner_and_tool(self) -> "Finding":
        if not self.scanner:
            self.scanner = self.tool
        if not self.tool:
            self.tool = self.scanner or ""
        return self


PUBLIC_FINDING_FIELDS = (
    "id",
    "scanner",
    "tool",
    "domain",
    "rule_id",
    "title",
    "severity",
    "file",
    "line",
    "evidence",
    "confidence",
    "explanation",
    "recommendation",
    "raw_category",
    "cwe",
)


def _coerce_confidence(value: object) -> FindingConfidence:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"low", "medium", "high"}:
            return lowered  # type: ignore[return-value]
    return "medium"


def _coerce_severity(value: object) -> FindingSeverity:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"critical", "high", "medium", "low"}:
            return lowered  # type: ignore[return-value]
    return "low"


def _extract_cwe(document: dict) -> object:
    if document.get("cwe") is not None:
        return document.get("cwe")
    if document.get("cwe_id") is not None:
        return document.get("cwe_id")
    metadata = document.get("metadata")
    if isinstance(metadata, dict):
        return metadata.get("cwe") or metadata.get("cwe_id")
    return None


def public_finding(document: dict) -> dict:
    raw_evidence = str(document.get("evidence") or "")
    raw_title = str(document.get("title") or "Untitled finding")
    raw_explanation = document.get("explanation")
    raw_recommendation = document.get("recommendation")

    finding = Finding.model_validate(
        {
            "id": document.get("id") or "finding",
            "domain": document.get("domain") or "Code Security",
            "rule_id": document.get("rule_id") or "UNSPECIFIED",
            "title": redact_text(raw_title),
            "severity": _coerce_severity(document.get("severity")),
            "file": document.get("file") or "unknown",
            "line": document.get("line"),
            "evidence": clamp_text(redact_text(raw_evidence), 1000),
            "confidence": _coerce_confidence(document.get("confidence")),
            "explanation": redact_text(raw_explanation) if isinstance(raw_explanation, str) else raw_explanation,
            "recommendation": (
                redact_text(raw_recommendation) if isinstance(raw_recommendation, str) else raw_recommendation
            ),
            "tool": document.get("tool") or document.get("scanner") or "unknown",
            "scanner": document.get("scanner") or document.get("tool"),
            "raw_category": redact_text(str(document["raw_category"])) if document.get("raw_category") else None,
            "cwe": _extract_cwe(document),
        }
    )
    return {
        **{field: getattr(finding, field) for field in PUBLIC_FINDING_FIELDS},
        "domain_display": canonical_domain(finding.domain),
        "ruleId": finding.rule_id,
        "remediation": finding.recommendation,
    }
