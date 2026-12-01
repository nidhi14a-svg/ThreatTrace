import asyncio
from pathlib import Path

import pytest

from app.core.config import settings

from app.scanners.base_scanner import BaseScanner
from app.schemas.scan import ScannerExecutionResult
from app.services.scanner_adapter import (
    MockScanner,
    coerce_scanner_result,
    normalize_raw_finding,
    production_scanners,
    run_scanners,
)


class _LegacyListScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "legacy"

    async def scan(self, workspace: str) -> list[dict]:
        return [
            {
                "rule_id": "LEG-001",
                "title": "Legacy list finding",
                "severity": "error",
                "file": "./src/app.py",
                "line": 12,
                "evidence": "api_key=sk-1234567890abcdef",
                "confidence": 0.92,
                "domain": "Custom Healthcare PHI",
            }
        ]


class _StructuredScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "structured"

    async def scan(self, workspace: str) -> ScannerExecutionResult:
        return ScannerExecutionResult(
            scanner_name="structured",
            status="partial",
            findings=[
                {
                    "rule_id": "STR-001",
                    "title": "Structured partial finding",
                    "severity": "warning",
                    "file": "api/routes.py",
                    "line": 4,
                    "evidence": "password=supersecretvalue",
                    "confidence": "certain",
                    "domain": "API Authorization",
                }
            ],
            duration_seconds=0.125,
            error="One rule timed out",
        )


class _CrashingScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "crashing"

    async def scan(self, workspace: str) -> list[dict]:
        raise RuntimeError("boom")


class _SlowScanner(BaseScanner):
    @property
    def name(self) -> str:
        return "slow"

    async def scan(self, workspace: str) -> list[dict]:
        await asyncio.sleep(5)
        return []


@pytest.mark.anyio
async def test_run_scanners_supports_structured_and_legacy_and_isolates_failures(tmp_path: Path, monkeypatch):
    monkeypatch.setattr("app.services.scanner_adapter.settings.scan_timeout_seconds", 1)
    findings, warnings, summaries = await run_scanners(
        tmp_path,
        "scan12345678",
        scanners=[
            ("crashing", _CrashingScanner()),
            ("legacy", _LegacyListScanner()),
            ("structured", _StructuredScanner()),
            ("slow", _SlowScanner()),
        ],
    )

    assert len(findings) == 2
    assert findings[0].rule_id == "LEG-001"
    assert findings[0].severity == "high"
    assert findings[0].confidence == "high"
    assert findings[0].domain == "Custom Healthcare PHI"
    assert "sk-1234567890abcdef" not in findings[0].evidence
    assert "[REDACTED]" in findings[0].evidence

    assert findings[1].rule_id == "STR-001"
    assert findings[1].severity == "medium"
    assert findings[1].confidence == "high"
    assert findings[1].domain == "API Authorization"
    assert "supersecretvalue" not in findings[1].evidence

    assert [summary.status for summary in summaries] == ["failed", "success", "partial", "failed"]
    assert summaries[1].finding_count == 1
    assert summaries[2].finding_count == 1
    assert any("crashing failed" in w for w in warnings)
    assert any("structured completed partially" in w for w in warnings)
    assert any("slow timed out" in w for w in warnings)


def test_coerce_scanner_result_handles_dict_and_skipped():
    coerced = coerce_scanner_result(
        {
            "scanner_name": "custom",
            "status": "skipped",
            "findings": [],
            "duration_seconds": 0.02,
            "error": "No matching files",
        },
        default_name="fallback",
        elapsed_seconds=0.1,
    )
    assert coerced.scanner_name == "custom"
    assert coerced.status == "skipped"
    assert coerced.error == "No matching files"


def test_normalize_raw_finding_confidence_and_domain():
    normalized = normalize_raw_finding(
        {
            "rule_id": "R-1",
            "title": "Test",
            "severity": "low",
            "confidence": "unrecognized-value",
            "domain": "  Supply Chain Integrity  ",
            "file": "../../etc/passwd",
        },
        scanner_name="semgrep",
        scan_id="abcdef123456",
        index=0,
    )
    assert normalized is not None
    assert normalized.confidence == "medium"
    assert normalized.domain == "Supply Chain Integrity"
    assert normalized.file == "passwd"


@pytest.mark.anyio
async def test_mock_and_production_registration(tmp_path: Path):
    (tmp_path / "app.py").write_text("SECRET_KEY = 'demo'\n", encoding="utf-8")
    (tmp_path / "requirements.txt").write_text("fastapi\n", encoding="utf-8")

    mock_result = await MockScanner().scan(str(tmp_path))
    assert isinstance(mock_result, ScannerExecutionResult)
    assert mock_result.status == "success"
    assert len(mock_result.findings) >= 3

    names = ["semgrep", "bandit", "secrets", "dependency", "custom-rules"]
    assert [(name, scanner.name) for name, scanner in production_scanners()] == [(name, name) for name in names]


def test_normalization_preserves_metadata_and_bounds_evidence():
    finding = normalize_raw_finding(
        {
            "rule_id": "DEMO", "domain": "Authentication & Access Control",
            "file": "src/app.py", "evidence": "sample " * 200,
            "raw_category": "authentication", "metadata": {"cwe_id": 287},
            "remediation": "Require authentication.",
        },
        scanner_name="custom-rules", scan_id="scan1234", index=0,
    )
    assert finding is not None
    assert finding.cwe == "CWE-287"
    assert finding.raw_category == "authentication"
    assert finding.recommendation == "Require authentication."
    assert len(finding.evidence) == 1000


@pytest.mark.anyio
async def test_missing_production_tools_keep_custom_findings(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "scanner_mode", "production")
    monkeypatch.setattr("app.services.scanner_adapter.shutil.which", lambda _path: None)

    async def custom_worker(workspace, _timeout):
        assert workspace == tmp_path
        finding = {
            "rule_id": "CUSTOM-001", "file": "src/app.py", "line": 1, "severity": "high",
            "domain": "Web Application Security", "recommendation": "Validate the input.",
        }
        return {"status": "success", "findings": [finding, finding]}

    monkeypatch.setattr("app.services.scanner_adapter._run_custom_worker", custom_worker)
    findings, warnings, summaries = await run_scanners(tmp_path, "scan1234")

    assert [item.status for item in summaries] == ["failed"] * 4 + ["success"]
    assert len(warnings) == 4
    assert [item.rule_id for item in findings] == ["CUSTOM-001"]
    assert findings[0].recommendation == "Validate the input."
