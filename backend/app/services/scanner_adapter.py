"""Isolated adapter between scan orchestration and Person 3's scanner modules.

Person 3 owns the scanner implementations. This module does not configure or
rewrite them. Production mode calls the existing ``scan(workspace)`` methods.
Mock mode never calls those classes.

Supported scanner interfaces
----------------------------
Subclass ``app.scanners.base_scanner.BaseScanner`` and implement:

    async def scan(self, workspace: str) -> ScannerExecutionResult | list[dict]

Preferred ``ScannerExecutionResult`` fields:
    scanner_name: str
    status: "success" | "partial" | "failed" | "skipped"
    findings: list[dict]
    duration_seconds: float
    error: str | None

Temporary compatibility with raw ``list[dict]`` return values is retained.

Registered production scanners, in call order:

    SemgrepScanner, BanditScanner, SecretsScanner, DependencyScanner

``custom_rules`` is intentionally not loaded until Person 3 exports a scanner.
"""

from __future__ import annotations

import asyncio
import logging
import time
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.security import clamp_text, redact_text
from app.scanners.bandit_scanner import BanditScanner
from app.scanners.base_scanner import BaseScanner
from app.scanners.dependency_scanner import DependencyScanner
from app.scanners.secrets_scanner import SecretsScanner
from app.scanners.semgrep_scanner import SemgrepScanner
from app.schemas.finding import Finding, FindingConfidence, FindingSeverity
from app.schemas.scan import (
    ScannerExecutionResult,
    ScannerExecutionStatus,
    ScannerExecutionSummary,
)

logger = logging.getLogger(__name__)

SCANNER_RESULT_CONTRACT = (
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

SEVERITY_MAP: dict[str, FindingSeverity] = {
    "critical": "critical",
    "crit": "critical",
    "high": "high",
    "error": "high",
    "medium": "medium",
    "moderate": "medium",
    "warning": "medium",
    "low": "low",
    "info": "low",
    "informational": "low",
}

CONFIDENCE_MAP: dict[str, FindingConfidence] = {
    "high": "high",
    "certain": "high",
    "confirmed": "high",
    "critical": "high",
    "medium": "medium",
    "moderate": "medium",
    "possible": "medium",
    "low": "low",
    "info": "low",
    "informational": "low",
    "tentative": "low",
}

VALID_SCANNER_STATUSES: set[str] = {"success", "partial", "failed", "skipped"}

DEFAULT_DOMAINS = {
    "semgrep": "Code Security",
    "bandit": "Code Security",
    "secrets": "Secrets Management",
    "dependency": "Dependency Security",
    "mock": "Code Security",
}

MAX_FINDINGS = 500


class MockScanner(BaseScanner):
    """Filename-only stand-in used when SCANNER_MODE=mock.

    It does not read file contents and does not call Person 3's scanners.
    """

    async def scan(self, workspace: str) -> ScannerExecutionResult:
        started = time.perf_counter()
        root = Path(workspace)
        files = sorted(path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file())
        if not files:
            return ScannerExecutionResult(
                scanner_name="mock",
                status="success",
                findings=[],
                duration_seconds=round(time.perf_counter() - started, 4),
                error=None,
            )
        sample = files[0]
        findings: list[dict[str, Any]] = [
            {
                "scanner": "mock",
                "tool": "mock",
                "domain": "Code Security",
                "rule_id": "MOCK-ARCHIVE-001",
                "title": "Mock finding: archive accepted for scanner integration",
                "severity": "low",
                "file": sample,
                "line": 1,
                "evidence": "Mock mode listed file names only and did not execute uploaded code.",
                "confidence": "low",
                "recommendation": "Set SCANNER_MODE=production after Person 3's scanners return findings.",
            }
        ]
        if any(name.endswith((".py", ".js", ".ts", ".java")) for name in files):
            source = next(name for name in files if name.endswith((".py", ".js", ".ts", ".java")))
            findings.append(
                {
                    "scanner": "mock",
                    "tool": "mock",
                    "domain": "Code Security",
                    "rule_id": "MOCK-CODE-001",
                    "title": "Mock finding: source file present",
                    "severity": "medium",
                    "file": source,
                    "line": 1,
                    "evidence": "Mock mode did not inspect source contents.",
                    "confidence": "low",
                }
            )
        if any(Path(name).name in {"requirements.txt", "package.json", "pyproject.toml"} for name in files):
            manifest = next(
                name
                for name in files
                if Path(name).name in {"requirements.txt", "package.json", "pyproject.toml"}
            )
            findings.append(
                {
                    "scanner": "mock",
                    "tool": "mock",
                    "domain": "Dependency Security",
                    "rule_id": "MOCK-DEP-001",
                    "title": "Mock finding: dependency manifest present",
                    "severity": "low",
                    "file": manifest,
                    "line": 1,
                    "evidence": "Mock mode did not query a dependency database.",
                    "confidence": "low",
                }
            )
        if any(".env" in name.lower() or "secret" in name.lower() for name in files):
            secret_file = next(name for name in files if ".env" in name.lower() or "secret" in name.lower())
            findings.append(
                {
                    "scanner": "mock",
                    "tool": "mock",
                    "domain": "Secrets Management",
                    "rule_id": "MOCK-SECRET-001",
                    "title": "Mock finding: secret-like file name present",
                    "severity": "high",
                    "file": secret_file,
                    "line": 1,
                    "evidence": "Mock mode matched the file name and did not read secret material.",
                    "confidence": "medium",
                }
            )
        return ScannerExecutionResult(
            scanner_name="mock",
            status="success",
            findings=findings,
            duration_seconds=round(time.perf_counter() - started, 4),
            error=None,
        )


def production_scanners() -> list[tuple[str, BaseScanner]]:
    return [
        ("semgrep", SemgrepScanner()),
        ("bandit", BanditScanner()),
        ("secrets", SecretsScanner()),
        ("dependency", DependencyScanner()),
    ]


def scanners_for_mode(mode: str | None = None) -> list[tuple[str, BaseScanner]]:
    selected = mode or settings.scanner_mode
    if selected == "mock":
        return [("mock", MockScanner())]
    return production_scanners()


def coerce_scanner_result(
    raw_output: object,
    *,
    default_name: str,
    elapsed_seconds: float,
) -> ScannerExecutionResult:
    """Coerce either Person 3's ScannerExecutionResult or legacy list[dict] into ScannerExecutionResult."""
    elapsed = round(max(0.0, float(elapsed_seconds)), 4)

    if isinstance(raw_output, list):
        return ScannerExecutionResult(
            scanner_name=default_name,
            status="success",
            findings=raw_output,
            duration_seconds=elapsed,
            error=None,
        )

    if isinstance(raw_output, ScannerExecutionResult):
        return ScannerExecutionResult(
            scanner_name=_text(raw_output.scanner_name) or default_name,
            status=_coerce_status(raw_output.status, has_findings=bool(raw_output.findings)),
            findings=list(raw_output.findings or []),
            duration_seconds=round(max(0.0, float(raw_output.duration_seconds or elapsed)), 4),
            error=_optional_text(raw_output.error, 500),
        )

    if isinstance(raw_output, dict) and ("findings" in raw_output or "status" in raw_output):
        raw_findings = raw_output.get("findings")
        findings_list = raw_findings if isinstance(raw_findings, list) else []
        raw_duration = raw_output.get("duration_seconds")
        duration = _coerce_duration(raw_duration, fallback=elapsed)
        return ScannerExecutionResult(
            scanner_name=_text(raw_output.get("scanner_name")) or default_name,
            status=_coerce_status(raw_output.get("status"), has_findings=bool(findings_list)),
            findings=findings_list,
            duration_seconds=duration,
            error=_optional_text(raw_output.get("error"), 500),
        )

    if hasattr(raw_output, "status") and hasattr(raw_output, "findings"):
        raw_findings = getattr(raw_output, "findings", None)
        findings_list = list(raw_findings) if isinstance(raw_findings, list) else []
        raw_duration = getattr(raw_output, "duration_seconds", None)
        return ScannerExecutionResult(
            scanner_name=_text(getattr(raw_output, "scanner_name", None)) or default_name,
            status=_coerce_status(getattr(raw_output, "status", None), has_findings=bool(findings_list)),
            findings=findings_list,
            duration_seconds=_coerce_duration(raw_duration, fallback=elapsed),
            error=_optional_text(getattr(raw_output, "error", None), 500),
        )

    return ScannerExecutionResult(
        scanner_name=default_name,
        status="failed",
        findings=[],
        duration_seconds=elapsed,
        error="Unexpected scanner return value.",
    )


async def run_scanners(
    workspace: Path,
    scan_id: str,
    *,
    scanners: list[tuple[str, BaseScanner]] | None = None,
) -> tuple[list[Finding], list[str], list[ScannerExecutionSummary]]:
    findings: list[Finding] = []
    warnings: list[str] = []
    summaries: list[ScannerExecutionSummary] = []
    per_scanner_timeout = max(1, settings.scan_timeout_seconds)
    active_scanners = scanners if scanners is not None else scanners_for_mode()
    limit_reached = False

    for name, scanner in active_scanners:
        started = time.perf_counter()
        try:
            raw_output = await asyncio.wait_for(scanner.scan(str(workspace)), timeout=per_scanner_timeout)
        except TimeoutError:
            elapsed = round(time.perf_counter() - started, 4)
            logger.error("Scanner %s timed out for scan %s", name, scan_id)
            warnings.append(f"{name} timed out")
            summaries.append(
                ScannerExecutionSummary(
                    scanner_name=name,
                    status="failed",
                    finding_count=0,
                    duration_seconds=elapsed,
                    error="Scanner timed out.",
                )
            )
            continue
        except Exception as exc:
            elapsed = round(time.perf_counter() - started, 4)
            logger.error("Scanner %s failed for scan %s: %s", name, scan_id, type(exc).__name__)
            warnings.append(f"{name} failed")
            summaries.append(
                ScannerExecutionSummary(
                    scanner_name=name,
                    status="failed",
                    finding_count=0,
                    duration_seconds=elapsed,
                    error="Scanner execution failed.",
                )
            )
            continue

        elapsed = round(time.perf_counter() - started, 4)
        execution = coerce_scanner_result(raw_output, default_name=name, elapsed_seconds=elapsed)
        scanner_label = execution.scanner_name or name

        if execution.status == "failed":
            msg = f"{scanner_label} failed"
            if execution.error:
                msg = f"{msg}: {execution.error}"
            warnings.append(msg)
        elif execution.status == "partial":
            msg = f"{scanner_label} completed partially"
            if execution.error:
                msg = f"{msg}: {execution.error}"
            warnings.append(msg)
        elif execution.status == "skipped":
            msg = f"{scanner_label} skipped"
            if execution.error:
                msg = f"{msg}: {execution.error}"
            warnings.append(msg)

        accepted_for_scanner = 0
        if not limit_reached:
            for item in execution.findings:
                if len(findings) >= MAX_FINDINGS:
                    limit_reached = True
                    warnings.append("Finding limit reached")
                    break
                normalized = normalize_raw_finding(
                    item,
                    scanner_name=scanner_label,
                    scan_id=scan_id,
                    index=len(findings),
                )
                if normalized is not None:
                    findings.append(normalized)
                    accepted_for_scanner += 1

        summaries.append(execution.to_summary(normalized_count=accepted_for_scanner))

    return findings, warnings, summaries


def normalize_raw_finding(raw: object, *, scanner_name: str, scan_id: str, index: int) -> Finding | None:
    if not isinstance(raw, dict):
        return None
    title = _text(raw.get("title"))
    rule_id = _text(raw.get("rule_id") or raw.get("ruleId") or raw.get("id"))
    if not title and not rule_id:
        return None
    scanner = _text(raw.get("scanner") or raw.get("tool") or scanner_name) or scanner_name
    tool = _text(raw.get("tool") or raw.get("scanner") or scanner_name) or scanner_name
    raw_domain = _text(raw.get("domain"))
    domain = raw_domain or DEFAULT_DOMAINS.get(scanner_name.lower(), "Code Security")
    evidence = redact_text(_text(raw.get("evidence")) or "No evidence supplied by the scanner.")
    return Finding(
        id=f"{scan_id[:8]}-{index + 1:03d}",
        scanner=scanner,
        tool=tool,
        domain=clamp_text(domain, 120),
        rule_id=clamp_text(rule_id or "UNSPECIFIED", 80),
        title=clamp_text(redact_text(title or rule_id), 200),
        severity=_severity(raw.get("severity")),
        file=_relative_file(raw.get("file") or raw.get("path") or "unknown"),
        line=_line(raw.get("line")),
        evidence=clamp_text(evidence, 2000),
        confidence=_confidence(raw.get("confidence")),
        explanation=_optional_text(raw.get("explanation"), 2000),
        recommendation=_optional_text(raw.get("recommendation"), 2000),
    )


def _coerce_status(value: object, *, has_findings: bool) -> ScannerExecutionStatus:
    text = _text(value).lower()
    if text in VALID_SCANNER_STATUSES:
        return text  # type: ignore[return-value]
    if text in {"ok", "completed", "done"}:
        return "success"
    if text in {"error", "timeout", "timed_out"}:
        return "failed"
    return "partial" if has_findings else "failed"


def _coerce_duration(value: object, *, fallback: float) -> float:
    if value is None or isinstance(value, bool):
        return fallback
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return fallback
    if parsed < 0:
        return fallback
    return round(parsed, 4)


def _severity(value: object) -> FindingSeverity:
    text = _text(value).lower()
    return SEVERITY_MAP.get(text, "medium")


def _confidence(value: object) -> FindingConfidence:
    if value is None or value == "" or isinstance(value, bool):
        return "medium"
    if isinstance(value, (int, float)):
        return _confidence_number(float(value))
    text = str(value).strip().lower()
    if text in CONFIDENCE_MAP:
        return CONFIDENCE_MAP[text]
    try:
        return _confidence_number(float(text))
    except ValueError:
        return "medium"


def _confidence_number(value: float) -> FindingConfidence:
    if value >= 0.8:
        return "high"
    if value >= 0.5:
        return "medium"
    return "low"


def _line(value: object) -> int | None:
    if value is None or isinstance(value, bool):
        return None
    try:
        line = int(value)
    except (TypeError, ValueError):
        return None
    if line < 1:
        return None
    return line


def _relative_file(value: object) -> str:
    text = _text(value).replace("\\", "/")
    while text.startswith("./"):
        text = text[2:]
    text = text.lstrip("/")
    if ".." in Path(text).parts or (len(text) >= 2 and text[1] == ":"):
        text = Path(text).name
    return clamp_text(text or "unknown", 512)


def _optional_text(value: object, limit: int) -> str | None:
    text = _text(value)
    if not text:
        return None
    return clamp_text(redact_text(text), limit)


def _text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()
