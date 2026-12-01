import os
import time
from pathlib import Path

import pytest

from app.core.config import settings
from app.database.repository import get_repository
from app.services.scan_service import get_scan_service
from tests.conftest import make_zip_bytes


def test_health_endpoints_and_cors(client):
    health = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert health.status_code == 200
    assert health.json()["data"]["status"] == "ok"
    assert health.headers.get("access-control-allow-origin") == "http://localhost:3000"

    api_health = client.get("/api/health")
    assert api_health.status_code == 200

    ready = client.get("/health/ready")
    assert ready.status_code == 200
    assert ready.json()["data"]["status"] == "ready"


def test_health_ready_returns_503_when_db_unavailable(client, memory_repo, monkeypatch):
    async def failing_ping():
        raise RuntimeError("db down")

    monkeypatch.setattr(memory_repo, "ping", failing_ping)
    response = client.get("/health/ready")
    assert response.status_code == 503
    assert response.json()["success"] is False


def test_scan_lifecycle_async_and_cleanup(client):
    archive = make_zip_bytes(
        {
            "src/app.py": "print('hello')\n",
            "requirements.txt": "fastapi==0.115.0\n",
            ".env.example": "TOKEN=placeholder\n",
        }
    )
    create_resp = client.post(
        "/api/scans",
        files={"file": ("project.zip", archive, "application/zip")},
    )
    assert create_resp.status_code == 202
    created = create_resp.json()["data"]
    assert created["status"] == "pending"
    scan_id = created["scan_id"]

    # FastAPI TestClient executes BackgroundTasks before returning, so scan completes cleanly.
    status_resp = client.get(f"/api/scans/{scan_id}")
    assert status_resp.status_code == 200
    scan_data = status_resp.json()["data"]
    assert scan_data["status"] == "completed"
    assert scan_data["finding_count"] >= 3
    assert scan_data["ai_status"] == "skipped_mock"
    assert scan_data["phase"] == "completed"
    assert scan_data["duration_seconds"] >= 0
    assert scan_data["files_scanned"] is None
    assert scan_data["security_score"] is None
    assert scan_data["scanner_coverage"] == "mock"
    assert sum(scan_data["severity_counts"].values()) == scan_data["finding_count"]
    assert not (Path(settings.workspace_base_dir) / scan_id).exists()
    assert len(scan_data["scanner_results"]) == 1
    assert scan_data["scanner_results"][0]["status"] == "success"

    # Uploaded archive and extracted workspace must be cleaned up after scan completion.
    assert not (Path(settings.upload_directory) / scan_id).exists()

    list_resp = client.get("/api/scans")
    assert list_resp.status_code == 200
    assert list_resp.json()["data"]["total"] == 1

    report_resp = client.get(f"/api/scans/{scan_id}/report")
    assert report_resp.status_code == 200
    report_payload = report_resp.json()["data"]
    assert report_payload["scan_id"] == scan_id
    assert report_payload["report"]["summary"]["total"] == scan_data["finding_count"]

    downloaded = client.get(f"/api/scans/{scan_id}/report?format=json")
    assert downloaded.json() == report_payload
    assert downloaded.headers["content-disposition"] == f'attachment; filename="threattrace-{scan_id}.json"'
    pdf = client.get(f"/api/scans/{scan_id}/report?format=pdf")
    assert pdf.status_code == 200
    assert pdf.headers["content-type"] == "application/pdf"
    assert pdf.content.startswith(b"%PDF-")
    assert client.get(f"/api/scans/{scan_id}/report?format=invalid").status_code == 422

    delete_resp = client.delete(f"/api/scans/{scan_id}")
    assert delete_resp.status_code == 200
    assert delete_resp.json()["data"]["deleted"] is True

    assert client.get(f"/api/scans/{scan_id}").status_code == 404
    assert client.get(f"/api/scans/{scan_id}/findings").status_code == 404
    assert client.get(f"/api/scans/{scan_id}/report").status_code == 404


def test_inline_scan_returns_201_completed(client):
    settings.scan_inline = True
    archive = make_zip_bytes({"main.py": "x = 1\n"})
    resp = client.post("/api/scans", files={"file": ("inline.zip", archive, "application/zip")})
    assert resp.status_code == 201
    data = resp.json()["data"]
    assert data["status"] == "completed"
    assert data["finding_count"] >= 2


@pytest.mark.anyio
async def test_report_not_ready_returns_409(client):
    await get_repository().insert_scan({"scan_id": "pending123", "status": "processing"})
    resp = client.get("/api/scans/pending123/report")
    assert resp.status_code == 409
    assert resp.json()["success"] is False


def test_scan_marks_failed_when_extraction_fails(client, monkeypatch):
    async def broken_extract(*_args, **_kwargs):
        raise RuntimeError("disk error")

    monkeypatch.setattr("app.services.scan_service.extract_archive", broken_extract)
    archive = make_zip_bytes({"main.py": "x = 1\n"})
    resp = client.post("/api/scans", files={"file": ("broken.zip", archive, "application/zip")})
    assert resp.status_code == 202
    scan_id = resp.json()["data"]["scan_id"]

    status_resp = client.get(f"/api/scans/{scan_id}")
    assert status_resp.status_code == 200
    assert status_resp.json()["data"]["status"] == "failed"
    assert status_resp.json()["data"]["error"] == "Scan execution failed."
    assert not (Path(settings.upload_directory) / scan_id).exists()


def test_orphan_sweep_retains_active_and_unrelated_directories():
    service = get_scan_service()
    root = Path(settings.upload_directory)
    old = root / ("a" * 32)
    active = root / ("b" * 32)
    unrelated = root / "unrelated"
    for item in (old, active, unrelated):
        item.mkdir(parents=True)
        earlier = time.time() - settings.upload_ttl_seconds - 10
        os.utime(item, (earlier, earlier))
    service._active_scans.add(active.name)

    service.sweep_orphans()

    assert not old.exists()
    assert active.is_dir()
    assert unrelated.is_dir()
