from datetime import datetime, timezone

from app.schemas.finding import Finding, public_finding
from app.schemas.report import Report
from app.schemas.scan import ScannerExecutionSummary


def build_report(
    scan: dict,
    findings: list[Finding],
    *,
    ai_status: str,
    warnings: list[str],
    scanner_results: list[ScannerExecutionSummary] | list[dict] | None = None,
) -> dict:
    serialized = [public_finding(finding.model_dump()) for finding in findings]
    by_severity = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_domain: dict[str, int] = {}
    by_scanner: dict[str, int] = {}
    for finding in serialized:
        severity = finding["severity"]
        by_severity[severity] = by_severity.get(severity, 0) + 1
        by_domain[finding["domain"]] = by_domain.get(finding["domain"], 0) + 1
        scanner_name = finding.get("scanner") or finding.get("tool") or "unknown"
        by_scanner[scanner_name] = by_scanner.get(scanner_name, 0) + 1
    normalized_results = [
        item.model_dump() if isinstance(item, ScannerExecutionSummary) else dict(item)
        for item in (scanner_results or [])
    ]
    payload = {
        "scan_id": scan["scan_id"],
        "generated_at": _now(),
        "filename": scan.get("filename"),
        "scanner_mode": scan.get("scanner_mode"),
        "ai_status": ai_status,
        "summary": {
            "total": len(serialized),
            "by_severity": by_severity,
            "by_domain": by_domain,
            "by_scanner": by_scanner,
        },
        "scanner_results": normalized_results,
        "findings": serialized,
        "warnings": list(warnings),
    }
    return Report(scan_id=scan["scan_id"], report=payload).model_dump()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
