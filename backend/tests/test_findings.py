import pytest
from pydantic import ValidationError

from app.core.exceptions import PersistenceError
from app.database.mongodb import MongoRepository
from app.schemas.finding import Finding
from tests.conftest import make_zip_bytes


def test_finding_schema_accepts_optional_line_and_custom_domain():
    finding = Finding(
        id="finding-001",
        domain="Custom Healthcare Compliance",
        rule_id="SECRET-001",
        title="Possible hardcoded API key",
        severity="high",
        file="src/config.py",
        evidence="API_KEY = [REDACTED]",
        confidence="medium",
        tool="secret-scanner",
    )
    assert finding.line is None
    assert finding.domain == "Custom Healthcare Compliance"
    assert finding.scanner == "secret-scanner"


def test_finding_schema_rejects_invalid_confidence_or_empty_domain():
    with pytest.raises(ValidationError):
        Finding(
            id="f1",
            domain="Code Security",
            rule_id="R1",
            title="Test",
            severity="low",
            file="a.py",
            evidence="e",
            confidence="certain",  # type: ignore[arg-type]
            tool="t",
        )

    with pytest.raises(ValidationError):
        Finding(
            id="f2",
            domain="   ",
            rule_id="R1",
            title="Test",
            severity="low",
            file="a.py",
            evidence="e",
            confidence="low",
            tool="t",
        )


def test_findings_endpoint_filters(client):
    archive = make_zip_bytes(
        {
            "src/app.py": "print('hi')\n",
            "requirements.txt": "fastapi\n",
            ".env.secret": "KEY=1\n",
        }
    )
    create_resp = client.post("/api/scans", files={"file": ("repo.zip", archive, "application/zip")})
    scan_id = create_resp.json()["data"]["scan_id"]

    all_findings = client.get(f"/api/scans/{scan_id}/findings")
    assert all_findings.status_code == 200
    assert all_findings.json()["data"]["total"] >= 4

    high_only = client.get(f"/api/scans/{scan_id}/findings?severity=high")
    assert high_only.status_code == 200
    assert high_only.json()["data"]["total"] == 1
    assert high_only.json()["data"]["findings"][0]["domain"] == "Secrets Management"

    display_filter = client.get(f"/api/scans/{scan_id}/findings", params={"domain": "SECRETS MANAGEMENT"})
    finding, = display_filter.json()["data"]["findings"]
    assert finding["domain_display"] == "SECRETS MANAGEMENT"
    assert finding["ruleId"] == finding["rule_id"]

    multi_sev = client.get(f"/api/scans/{scan_id}/findings?severity=high,medium")
    assert multi_sev.status_code == 200
    assert multi_sev.json()["data"]["total"] == 2

    by_file = client.get(f"/api/scans/{scan_id}/findings?file=requirements")
    assert by_file.status_code == 200
    assert by_file.json()["data"]["total"] == 1

    bad_sev = client.get(f"/api/scans/{scan_id}/findings?severity=extreme")
    assert bad_sev.status_code == 422


@pytest.mark.anyio
async def test_mongo_repository_maps_driver_errors_to_persistence_error():
    class _BrokenCollection:
        async def insert_one(self, *_args, **_kwargs):
            raise ConnectionError("mongo unreachable")

        async def find_one(self, *_args, **_kwargs):
            raise ConnectionError("mongo unreachable")

    class _BrokenDB:
        scans = _BrokenCollection()
        findings = _BrokenCollection()
        reports = _BrokenCollection()

    repo = MongoRepository.__new__(MongoRepository)
    repo.database = _BrokenDB()

    with pytest.raises(PersistenceError):
        await repo.insert_scan({"scan_id": "s1", "status": "pending"})

    with pytest.raises(PersistenceError):
        await repo.get_scan("s1")
