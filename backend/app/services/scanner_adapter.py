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

    SemgrepScanner, BanditScanner, SecretsScanner, DependencyScanner, CustomRulesScanner
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import shutil
import sys
import time
from pathlib import Path
from typing import Any

from app.core.config import settings
from app.core.security import clamp_text, redact_text
from app.scanners.base_scanner import BaseScanner
from app.scanners.custom_rules import CustomRulesScanner
from app.scanners.suppression import deduplicate_findings
from app.scanners.worker_runner import get_available_scanners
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

    @property
    def name(self) -> str:
        return "mock"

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
    timeout = min(settings.scanner_timeout_seconds, settings.scan_timeout_seconds)
    return [(scanner.name, scanner) for scanner in get_available_scanners(timeout).values()]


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
    active_scanners = scanners if scanners is not None else scanners_for_mode()
    production = scanners is None and settings.scanner_mode == "production"
    budget = min(settings.scanner_timeout_seconds, settings.scan_timeout_seconds)

    async def execute(name: str, scanner: BaseScanner) -> ScannerExecutionResult:
        started = time.perf_counter()
        error = None
        try:
            if production and hasattr(scanner, "binary_path"):
                binary = shutil.which(scanner.binary_path)
                if not binary or (Path(binary).suffix.lower() in {".bat", ".cmd"}):
                    return ScannerExecutionResult(scanner_name=name, status="failed", error="Scanner executable unavailable.")
                scanner.binary_path = str(Path(binary).resolve())
                scanner.timeout_seconds = min(scanner.timeout_seconds, budget)
                if name == "semgrep":
                    rules = Path(scanner.rules)
                    if not rules.is_file() and not rules.is_dir():
                        return ScannerExecutionResult(scanner_name=name, status="failed", error="Semgrep requires a trusted local rules file or directory.")
                    scanner.rules = str(rules.resolve())
                if name == "dependency":
                    scanner.offline = True
                if getattr(scanner, "config_path", None):
                    scanner.config_path = str(Path(scanner.config_path).resolve())
                # CLI adapters own their subprocess timeout and reap their children.
                raw = await scanner.scan(str(workspace))
            elif production and isinstance(scanner, CustomRulesScanner):
                raw = await _run_custom_worker(workspace, budget)
            else:
                raw = await asyncio.wait_for(scanner.scan(str(workspace)), timeout=budget)
            return coerce_scanner_result(raw, default_name=name, elapsed_seconds=time.perf_counter() - started)
        except TimeoutError:
            error = "Scanner timed out."
        except Exception as exc:
            logger.error("Scanner %s failed for scan %s: %s", name, scan_id, type(exc).__name__)
            error = "Scanner execution failed."
        return ScannerExecutionResult(
            scanner_name=name, status="failed", error=error,
            duration_seconds=round(time.perf_counter() - started, 4),
        )

    if production:
        executions = await asyncio.gather(*(execute(name, scanner) for name, scanner in active_scanners))
    else:
        executions = [await execute(name, scanner) for name, scanner in active_scanners]

    for execution in executions:
        scanner_label = execution.scanner_name
        accepted_for_scanner = 0
        if production and execution.error:
            # External diagnostics may contain unstructured source data.
            safe_errors = {
                "Scanner executable unavailable.",
                "Semgrep requires a trusted local rules file or directory.",
                "Scanner timed out.",
            }
            if execution.error not in safe_errors:
                execution.error = "Scanner reported an execution or coverage issue."
        if execution.status == "failed":
            msg = f"{scanner_label} timed out" if execution.error == "Scanner timed out." else f"{scanner_label} failed"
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
        for item in execution.findings:
            try:
                normalized = normalize_raw_finding(item, scanner_name=scanner_label, scan_id=scan_id, index=len(findings))
            except (ValueError, TypeError, OverflowError):
                normalized = None
            if normalized is not None:
                findings.append(normalized)
                accepted_for_scanner += 1

        if accepted_for_scanner != len(execution.findings):
            warnings.append(f"{scanner_label} emitted invalid findings")
        summaries.append(execution.to_summary(normalized_count=accepted_for_scanner))

    if production:
        findings, _ = deduplicate_findings(findings)
    if len(findings) > MAX_FINDINGS:
        findings = findings[:MAX_FINDINGS]
        warnings.append("Finding limit reached")

    return findings, warnings, summaries


async def _run_custom_worker(workspace: Path, timeout: int) -> dict:
    # Custom rules traverse files synchronously, so an event-loop timeout alone
    # cannot interrupt them. Run the existing static worker in a child process.
    project = Path(__file__).resolve().parents[2]
    entrypoint = (
        "import sys; sys.path.insert(0, sys.argv.pop(1)); "
        "from app.scanners.worker_runner import main; raise SystemExit(main())"
    )
    env = {key: os.environ[key] for key in ("SYSTEMROOT", "TEMP", "TMP", "TMPDIR") if key in os.environ}
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-I", "-B", "-X", "utf8", "-c", entrypoint, str(project),
        "--workspace", str(workspace.resolve()), "--scanners", "custom_rules",
        "--timeout", str(timeout), "--raw",
        cwd=project, env=env, stdin=asyncio.subprocess.DEVNULL,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL,
    )
    try:
        output, _ = await asyncio.wait_for(process.communicate(), timeout=timeout)
    except (TimeoutError, asyncio.CancelledError):
        if process.returncode is None:
            try:
                process.kill()
            except ProcessLookupError:
                pass
        await process.communicate()
        raise
    if process.returncode:
        raise RuntimeError("Custom rules worker failed.")
    return json.loads(output)["scanner_results"]["custom_rules"]


def normalize_raw_finding(raw: object, *, scanner_name: str, scan_id: str, index: int) -> Finding | None:
    if not isinstance(raw, dict):
        return None
    title = _text(raw.get("title") or raw.get("message"))
    rule_id = _text(raw.get("rule_id") or raw.get("ruleId") or raw.get("id"))
    if not title and not rule_id:
        return None
    scanner = _text(raw.get("scanner") or raw.get("tool") or scanner_name) or scanner_name
    tool = _text(raw.get("tool") or raw.get("scanner") or scanner_name) or scanner_name
    raw_domain = _text(raw.get("domain") or raw.get("canonical_domain"))
    domain = raw_domain or DEFAULT_DOMAINS.get(scanner_name.lower(), "Code Security")
    evidence = redact_text(BaseScanner.redact_evidence(_text(raw.get("evidence"))))
    metadata = raw.get("metadata")
    metadata = metadata if isinstance(metadata, dict) else {}
    return Finding(
        id=f"{scan_id[:8]}-{index + 1:03d}",
        scanner=scanner,
        tool=tool,
        domain=clamp_text(redact_text(domain), 120),
        rule_id=clamp_text(redact_text(rule_id) or "UNSPECIFIED", 80),
        title=clamp_text(redact_text(title or rule_id), 200),
        severity=_severity(raw.get("severity")),
        file=_relative_file(raw.get("file") or raw.get("path") or "unknown"),
        line=_line(raw.get("line")),
        evidence=clamp_text(evidence, 1000),
        confidence=_confidence(raw.get("confidence")),
        explanation=_optional_text(raw.get("explanation"), 2000),
        recommendation=_optional_text(raw.get("recommendation") or raw.get("remediation"), 2000),
        raw_category=_optional_text(raw.get("raw_category") or raw.get("category") or raw.get("canonical_domain"), 120),
        cwe=raw.get("cwe") or raw.get("cwe_id") or metadata.get("cwe") or metadata.get("cwe_id"),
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
    if text.startswith("/") or ".." in Path(text).parts or (len(text) >= 2 and text[1] == ":"):
        text = Path(text).name
    return clamp_text(redact_text(text) or "unknown", 512)


def _optional_text(value: object, limit: int) -> str | None:
    text = _text(value)
    if not text:
        return None
    return clamp_text(redact_text(text), limit)


def _text(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()
