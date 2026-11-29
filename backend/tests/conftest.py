import io
import zipfile
from collections.abc import Generator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.ai.ai_service import set_ai_service
from app.core.config import settings
from app.database.memory import MemoryRepository
from app.database.repository import set_repository
from app.main import app
from app.services.scan_service import set_scan_service


def make_zip_bytes(entries: dict[str, bytes | str]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, content in entries.items():
            data = content.encode("utf-8") if isinstance(content, str) else content
            archive.writestr(name, data)
    return buffer.getvalue()


@pytest.fixture
def memory_repo() -> MemoryRepository:
    return MemoryRepository()


@pytest.fixture(autouse=True)
def isolated_backend_state(tmp_path: Path, memory_repo: MemoryRepository) -> Generator[MemoryRepository, None, None]:
    saved = {
        "upload_directory": settings.upload_directory,
        "workspace_base_dir": settings.workspace_base_dir,
        "ai_allow_external_provider": settings.ai_allow_external_provider,
        "repository_backend": settings.repository_backend,
        "scanner_mode": settings.scanner_mode,
        "scan_inline": settings.scan_inline,
        "ai_enabled": settings.ai_enabled,
        "ai_api_key": settings.ai_api_key,
        "ai_model": settings.ai_model,
        "max_upload_size": settings.max_upload_size,
        "max_extracted_size": settings.max_extracted_size,
        "max_archive_entries": settings.max_archive_entries,
        "max_compression_ratio": settings.max_compression_ratio,
        "max_entry_size": settings.max_entry_size,
    }
    settings.upload_directory = str(tmp_path / "uploads")
    settings.workspace_base_dir = str(tmp_path / "workspaces")
    settings.ai_allow_external_provider = False
    settings.repository_backend = "memory"
    settings.scanner_mode = "mock"
    settings.scan_inline = False
    settings.ai_enabled = True
    settings.ai_api_key = None
    settings.ai_model = None

    set_repository(memory_repo)
    set_ai_service(None)
    set_scan_service(None)

    try:
        yield memory_repo
    finally:
        set_repository(None)
        set_ai_service(None)
        set_scan_service(None)
        for key, value in saved.items():
            setattr(settings, key, value)


@pytest.fixture
def client() -> Generator[TestClient, None, None]:
    with TestClient(app) as test_client:
        yield test_client
