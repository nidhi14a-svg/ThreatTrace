from typing import Any

from pydantic import BaseModel

from app.schemas.finding import public_finding


class Report(BaseModel):
    scan_id: str
    report: Any | None = None


def public_report(document: dict) -> dict:
    envelope = Report.model_validate(document).model_dump()
    report = envelope["report"]
    if isinstance(report, dict):
        report["findings"] = [public_finding(finding) for finding in report.get("findings", [])]
        if report.get("scanner_coverage") != "complete":
            report["security_score"] = None
        if not report.get("scanner_coverage"):
            report["files_scanned"] = None
    return envelope
