import json

import httpx
import pytest

from app.ai.ai_service import AIService
from app.core.config import settings
from app.schemas.finding import Finding
from app.schemas.scan import ScannerExecutionSummary
from app.services.report_service import build_report


def _sample_finding(finding_id: str = "scan1234-001", severity: str = "high") -> Finding:
    return Finding(
        id=finding_id,
        domain="Code Security",
        rule_id="B105",
        title="Hardcoded password string",
        severity=severity,  # type: ignore[arg-type]
        file="src/config.py",
        line=10,
        evidence="password=[REDACTED]",
        confidence="high",
        tool="bandit",
        scanner="bandit",
    )


@pytest.mark.anyio
async def test_ai_service_skips_cleanly_without_api_key():
    findings = [_sample_finding()]
    updated, status = await AIService().explain(findings)
    assert status == "skipped_missing_key"
    assert updated == findings


@pytest.mark.anyio
async def test_ai_service_enriches_existing_findings_and_ignores_hallucinated_ids():
    settings.ai_api_key = "test-key"

    def handler(request: httpx.Request) -> httpx.Response:
        body = {
            "choices": [
                {
                    "message": {
                        "content": json.dumps(
                            {
                                "results": [
                                    {
                                        "id": "scan1234-001",
                                        "explanation": "Exposes credentials in source.",
                                        "recommendation": "Move to env vars. api_key=sk-secret9999999999",
                                    },
                                    {
                                        "id": "invented-999",
                                        "explanation": "Should be ignored",
                                        "recommendation": "Should be ignored",
                                    },
                                ]
                            }
                        )
                    }
                }
            ]
        }
        return httpx.Response(200, json=body)

    service = AIService(transport=httpx.MockTransport(handler))
    updated, status = await service.explain([_sample_finding()])

    assert status == "completed"
    assert len(updated) == 1
    assert updated[0].explanation == "Exposes credentials in source."
    assert "[REDACTED]" in (updated[0].recommendation or "")
    assert "sk-secret9999999999" not in (updated[0].recommendation or "")


@pytest.mark.anyio
async def test_ai_service_handles_provider_errors_gracefully():
    settings.ai_api_key = "test-key"

    def failing_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(503, json={"error": "upstream unavailable"})

    service = AIService(transport=httpx.MockTransport(failing_handler))
    findings = [_sample_finding()]
    updated, status = await service.explain(findings)

    assert status == "provider_error"
    assert updated == findings


def test_build_report_aggregates_summary_and_scanner_results():
    scan = {"scan_id": "scan1234", "filename": "demo.zip", "scanner_mode": "mock"}
    findings = [_sample_finding("scan1234-001", "high"), _sample_finding("scan1234-002", "low")]
    summaries = [
        ScannerExecutionSummary(scanner_name="bandit", status="success", finding_count=2, duration_seconds=0.2)
    ]

    envelope = build_report(
        scan,
        findings,
        ai_status="skipped_missing_key",
        warnings=["sample warning"],
        scanner_results=summaries,
    )
    report = envelope["report"]
    assert envelope["scan_id"] == "scan1234"
    assert report["summary"]["total"] == 2
    assert report["summary"]["by_severity"] == {"critical": 0, "high": 1, "medium": 0, "low": 1}
    assert report["summary"]["by_domain"] == {"Code Security": 2}
    assert report["summary"]["by_scanner"] == {"bandit": 2}
    assert report["scanner_results"][0]["scanner_name"] == "bandit"
    assert report["warnings"] == ["sample warning"]
