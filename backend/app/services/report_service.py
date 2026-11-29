"""Build security reports from normalized findings and recorded scan coverage."""

from __future__ import annotations

from datetime import datetime, timezone
from io import BytesIO
from xml.sax.saxutils import escape

from app.schemas.finding import Finding, public_finding
from app.schemas.report import Report
from app.schemas.scan import ScannerExecutionSummary

_SCORE_PENALTIES: dict[str, tuple[int, int]] = {
    "critical": (25, 60),
    "high": (10, 40),
    "medium": (5, 25),
    "low": (1, 10),
}


def severity_counts(findings: list[Finding]) -> dict[str, int]:
    counts = dict.fromkeys(_SCORE_PENALTIES, 0)
    for finding in findings:
        counts[finding.severity] += 1
    return counts


def compute_security_score(findings: list[Finding]) -> int:
    counts = severity_counts(findings)
    penalty = sum(min(counts[severity] * points, cap) for severity, (points, cap) in _SCORE_PENALTIES.items())
    return max(0, 100 - penalty)


def scanner_coverage(
    results: list[ScannerExecutionSummary], warnings: list[str], mode: str | None,
) -> str:
    if mode == "mock":
        return "mock"
    statuses = {item.status for item in results}
    if not statuses.intersection({"success", "partial"}):
        return "unavailable"
    expected = {"semgrep", "bandit", "secrets", "dependency", "custom-rules"}
    if {item.scanner_name for item in results} == expected and statuses == {"success"} and not warnings:
        return "complete"
    return "partial"


def build_report(
    scan: dict,
    findings: list[Finding],
    *,
    ai_status: str,
    warnings: list[str],
    scanner_results: list[ScannerExecutionSummary] | list[dict] | None = None,
) -> dict:
    """Build the full JSON report envelope and return ``{"scan_id": ..., "report": {...}}``."""
    serialized = [public_finding(finding.model_dump()) for finding in findings]

    by_severity: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    by_domain: dict[str, int] = {}
    by_domain_display: dict[str, int] = {}
    by_scanner: dict[str, int] = {}

    for finding in serialized:
        severity = finding["severity"]
        by_severity[severity] = by_severity.get(severity, 0) + 1

        raw_domain = finding["domain"]
        by_domain[raw_domain] = by_domain.get(raw_domain, 0) + 1
        display = finding["domain_display"]
        by_domain_display[display] = by_domain_display.get(display, 0) + 1

        scanner_name = finding.get("scanner") or finding.get("tool") or "unknown"
        by_scanner[scanner_name] = by_scanner.get(scanner_name, 0) + 1

    normalized_results = [
        item.model_dump() if isinstance(item, ScannerExecutionSummary) else dict(item)
        for item in (scanner_results or [])
    ]

    coverage = scan.get("scanner_coverage")
    report_warnings = list(warnings)
    if coverage and coverage != "complete":
        report_warnings.append(f"Scanner coverage is {coverage}. Security score is unavailable.")

    payload: dict = {
        "scan_id": scan["scan_id"],
        "generated_at": _now(),
        "filename": scan.get("filename"),
        "scanner_mode": scan.get("scanner_mode"),
        "ai_status": ai_status,
        "security_score": scan.get("security_score") if coverage == "complete" else None,
        "scanner_coverage": coverage,
        "duration_seconds": scan.get("duration_seconds"),
        "files_scanned": scan.get("files_scanned"),
        "summary": {
            "total": len(serialized),
            "by_severity": by_severity,
            "by_domain": by_domain,
            "by_domain_display": by_domain_display,
            "by_scanner": by_scanner,
        },
        "scanner_results": normalized_results,
        "findings": serialized,
        "warnings": report_warnings,
    }
    return Report(scan_id=scan["scan_id"], report=payload).model_dump()


def generate_pdf_report(envelope: dict) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer

    report = envelope["report"]
    styles = getSampleStyleSheet()
    story = []

    def add(value: object, style: str = "Normal") -> None:
        text = escape(str(value)).replace("\n", "<br/>")
        story.append(Paragraph(text, styles[style]))

    add("ThreatTrace Security Report", "Title")
    add(f"Scan {envelope['scan_id']} | {report.get('filename') or 'Archive'}")
    add(f"Generated {report.get('generated_at')} | AI {report.get('ai_status')}")
    add(f"Scanner coverage: {report.get('scanner_coverage') or 'unknown'}")
    score = report.get("security_score")
    add(f"Security score: {score}/100" if score is not None else "Security score unavailable")
    if report.get("duration_seconds") is not None:
        add(f"Duration: {report['duration_seconds']} seconds")

    summary = report["summary"]
    for title, counts in (
        ("Severity summary", summary["by_severity"]),
        ("Domain summary", summary.get("by_domain_display", summary["by_domain"])),
    ):
        add(title, "Heading2")
        for label, count in sorted(counts.items()):
            add(f"{label}: {count}")

    add("Scanner execution", "Heading2")
    for scanner in report.get("scanner_results", []):
        add(f"{scanner['scanner_name']}: {scanner['status']} "
            f"({scanner['finding_count']} findings, {scanner['duration_seconds']} seconds)")
    for warning in report.get("warnings", []):
        add(warning)

    add("Findings", "Heading2")
    if not report["findings"]:
        add("No findings recorded.")
    for finding in report["findings"]:
        add(f"{finding['severity'].upper()} | {finding['title']}", "Heading3")
        location = finding["file"]
        if finding["line"] is not None:
            location += f":{finding['line']}"
        add(f"{finding['rule_id']} | {finding['domain_display']} | {location}")
        add(f"Confidence: {finding['confidence']} | Scanner: {finding['scanner']}")
        for field, label in (
            ("cwe", "CWE"), ("evidence", "Evidence"), ("explanation", "Explanation"),
            ("recommendation", "Remediation"),
        ):
            if finding.get(field):
                add(f"{label}: {finding[field]}")
        story.append(Spacer(1, 8))

    buffer = BytesIO()
    SimpleDocTemplate(buffer, pagesize=A4, title="ThreatTrace Security Report").build(story)
    return buffer.getvalue()


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
