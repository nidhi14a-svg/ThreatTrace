import io
import stat
import zipfile
from pathlib import Path

import pytest

from app.core.config import Settings, settings
from app.core.exceptions import UploadRejected
from app.utils.file_utils import safe_extract, validate_zip_file
from tests.conftest import make_zip_bytes


def test_default_zip_limits_match_policy():
    fresh = Settings()
    assert fresh.max_upload_size == 104857600
    assert fresh.max_archive_entries == 5000
    assert fresh.max_extracted_size == 262144000
    assert fresh.max_compression_ratio == 100.0
    assert fresh.max_entry_size == 52428800


def test_valid_zip_extracts_cleanly(tmp_path: Path):
    archive_file = tmp_path / "project.zip"
    archive_file.write_bytes(make_zip_bytes({"src/app.py": "print('safe')\n", "requirements.txt": "fastapi==0.115.0\n"}))

    validate_zip_file(archive_file, settings)
    extracted = safe_extract(archive_file, tmp_path / "workspace", settings)

    assert extracted == ["src/app.py", "requirements.txt"]
    assert (tmp_path / "workspace" / "src" / "app.py").read_text(encoding="utf-8") == "print('safe')\n"


@pytest.mark.parametrize(
    "bad_name",
    [
        "../escape.py",
        "nested/../../escape.py",
        "/etc/passwd",
        "C:/Windows/win.ini",
        "dir/trailing_dot.",
    ],
)
def test_rejects_unsafe_paths(tmp_path: Path, bad_name: str):
    archive_file = tmp_path / "bad_path.zip"
    archive_file.write_bytes(make_zip_bytes({bad_name: "x"}))

    with pytest.raises(UploadRejected):
        validate_zip_file(archive_file, settings)


def test_rejects_symlink_in_zip(tmp_path: Path):
    archive_file = tmp_path / "symlink.zip"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as archive:
        info = zipfile.ZipInfo("link.py")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        archive.writestr(info, "/etc/passwd")
    archive_file.write_bytes(buf.getvalue())

    with pytest.raises(UploadRejected, match="symbolic links"):
        validate_zip_file(archive_file, settings)


def test_rejects_excessive_entries_and_extracted_size(tmp_path: Path):
    low_entries = Settings(max_archive_entries=2)
    many_entries_zip = tmp_path / "many.zip"
    many_entries_zip.write_bytes(make_zip_bytes({"a.txt": "1", "b.txt": "2", "c.txt": "3"}))
    with pytest.raises(UploadRejected, match="too many entries"):
        validate_zip_file(many_entries_zip, low_entries)

    low_extracted = Settings(max_extracted_size=10)
    big_zip = tmp_path / "big.zip"
    big_zip.write_bytes(make_zip_bytes({"a.txt": "0123456789ABCDEF"}))
    with pytest.raises(UploadRejected, match="extraction limit"):
        validate_zip_file(big_zip, low_extracted)


def test_rejects_excessive_compression_ratio(tmp_path: Path):
    archive_file = tmp_path / "bomb.zip"
    archive_file.write_bytes(make_zip_bytes({"zeros.txt": b"A" * 50000}))
    strict_ratio = Settings(max_compression_ratio=5.0)

    with pytest.raises(UploadRejected, match="compression"):
        validate_zip_file(archive_file, strict_ratio)


def test_upload_endpoint_rejects_non_zip_and_oversized(client):
    bad_ext = client.post(
        "/api/scans",
        files={"file": ("script.py", b"print(1)", "text/plain")},
    )
    assert bad_ext.status_code == 400
    assert bad_ext.json()["success"] is False

    bad_magic = client.post(
        "/api/scans",
        files={"file": ("fake.zip", b"not-a-zip-payload", "application/zip")},
    )
    assert bad_magic.status_code == 400
    assert bad_magic.json()["success"] is False

    settings.max_upload_size = 20
    payload = make_zip_bytes({"main.py": "print('hello world from test')"})
    oversized = client.post(
        "/api/scans",
        files={"file": ("repo.zip", payload, "application/zip")},
    )
    assert oversized.status_code == 413
    assert oversized.json()["success"] is False


@pytest.mark.parametrize("names", [
    ("src/aux.txt",), ("src/file.txt:stream",), (".git/config",),
    ("src", "src/app.py"), ("Src/a.py", "src/b.py"),
])
def test_upload_rejects_windows_aliases_git_metadata_and_conflicts(client, names):
    archive = make_zip_bytes({name: "data" for name in names})
    response = client.post("/api/scans", files={"file": ("repo.zip", archive, "application/zip")})
    assert response.status_code == 400
