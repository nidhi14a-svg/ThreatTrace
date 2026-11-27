from typing import Literal

from pydantic import BaseModel, field_validator, model_validator

FindingSeverity = Literal["critical", "high", "medium", "low"]
FindingConfidence = Literal["low", "medium", "high"]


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

    @field_validator("domain", mode="before")
    @classmethod
    def validate_domain(cls, value: object) -> str:
        if value is None:
            raise ValueError("domain must be a non-empty string")
        text = str(value).strip()
        if not text:
            raise ValueError("domain must be a non-empty string")
        return text[:120]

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
)


def _coerce_confidence(value: object) -> FindingConfidence:
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"low", "medium", "high"}:
            return lowered  # type: ignore[return-value]
    return "medium"


def public_finding(document: dict) -> dict:
    finding = Finding.model_validate(
        {
            "id": document.get("id") or "finding",
            "domain": document.get("domain") or "Code Security",
            "rule_id": document.get("rule_id") or "UNSPECIFIED",
            "title": document.get("title") or "Untitled finding",
            "severity": document.get("severity") or "low",
            "file": document.get("file") or "unknown",
            "line": document.get("line"),
            "evidence": document.get("evidence") or "",
            "confidence": _coerce_confidence(document.get("confidence")),
            "explanation": document.get("explanation"),
            "recommendation": document.get("recommendation"),
            "tool": document.get("tool") or document.get("scanner") or "unknown",
            "scanner": document.get("scanner") or document.get("tool"),
        }
    )
    return {field: getattr(finding, field) for field in PUBLIC_FINDING_FIELDS}
