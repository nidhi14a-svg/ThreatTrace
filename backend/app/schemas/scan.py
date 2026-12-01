from typing import Any, Literal

from pydantic import BaseModel, Field

ScannerExecutionStatus = Literal["success", "partial", "failed", "skipped"]


class ScannerExecutionSummary(BaseModel):
    scanner_name: str
    status: ScannerExecutionStatus
    finding_count: int = Field(default=0, ge=0)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    error: str | None = None


class ScannerExecutionResult(BaseModel):
    """Agreed Person 3 scanner execution result contract."""

    scanner_name: str
    status: ScannerExecutionStatus
    findings: list[dict[str, Any]] = Field(default_factory=list)
    duration_seconds: float = Field(default=0.0, ge=0.0)
    error: str | None = None

    def to_summary(self, normalized_count: int | None = None) -> ScannerExecutionSummary:
        return ScannerExecutionSummary(
            scanner_name=self.scanner_name,
            status=self.status,
            finding_count=len(self.findings) if normalized_count is None else normalized_count,
            duration_seconds=round(max(0.0, float(self.duration_seconds)), 4),
            error=self.error,
        )


class ScanStatus(BaseModel):
    scan_id: str
    status: Literal["pending", "processing", "completed", "failed"]
    filename: str | None = None
    created_at: str | None = None
    updated_at: str | None = None
    finding_count: int = 0
    error: str | None = None
    scanner_mode: str | None = None
    ai_status: str | None = None
    warnings: list[str] = Field(default_factory=list)
    scanner_results: list[ScannerExecutionSummary] = Field(default_factory=list)
    phase: str | None = None
    severity_counts: dict[str, int] = Field(default_factory=dict)
    scanner_coverage: str | None = None
    duration_seconds: float | None = None
    files_scanned: int | None = None
    security_score: int | None = None


def public_scan(document: dict) -> dict:
    status = ScanStatus.model_validate(
        {
            "scan_id": document["scan_id"],
            "status": document["status"],
            "filename": document.get("filename"),
            "created_at": document.get("created_at"),
            "updated_at": document.get("updated_at"),
            "finding_count": document.get("finding_count", 0),
            "error": document.get("error"),
            "scanner_mode": document.get("scanner_mode"),
            "ai_status": document.get("ai_status"),
            "warnings": document.get("warnings") or [],
            "scanner_results": document.get("scanner_results") or [],
            "phase": document.get("phase"),
            "severity_counts": document.get("severity_counts") or {},
            "scanner_coverage": document.get("scanner_coverage"),
            "duration_seconds": document.get("duration_seconds"),
            "files_scanned": document.get("files_scanned") if document.get("scanner_coverage") else None,
            "security_score": document.get("security_score") if document.get("scanner_coverage") == "complete" else None,
        }
    )
    return status.model_dump()
