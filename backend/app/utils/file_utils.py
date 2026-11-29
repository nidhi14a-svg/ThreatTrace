import os
import re
import shutil
import time
import stat
import zipfile
from pathlib import Path

from app.core.config import Settings
from app.core.exceptions import UploadRejected

ALLOWED_CONTENT_TYPES = {
    "application/zip",
    "application/x-zip-compressed",
    "application/x-zip",
    "multipart/x-zip",
    "application/octet-stream",
}
ZIP_SIGNATURES = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
READ_CHUNK = 64 * 1024
SCAN_DIRECTORY_ID = re.compile(r"[0-9a-f]{32}")
WINDOWS_DEVICES = re.compile(r"(?i)(CON|PRN|AUX|NUL|CONIN\$|CONOUT\$|(?:COM|LPT)[1-9???])")


def content_type_allowed(content_type: str | None) -> bool:
    if content_type is None or not content_type.strip():
        return True
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type in ALLOWED_CONTENT_TYPES


def has_zip_magic(header: bytes) -> bool:
    return header.startswith(ZIP_SIGNATURES)


def sanitize_original_filename(filename: str | None) -> str:
    if not filename or not str(filename).strip():
        raise UploadRejected("A ZIP file is required.")
    base = Path(str(filename).replace("\\", "/")).name.strip()
    if not base or base in {".", ".."}:
        raise UploadRejected("The uploaded file name is not valid.")
    if not base.lower().endswith(".zip"):
        raise UploadRejected("Only .zip archives are accepted.")
    if len(base) > 255:
        raise UploadRejected("The uploaded file name is too long.")
    if any(ord(character) < 32 for character in base):
        raise UploadRejected("The uploaded file name contains invalid characters.")
    return base


def scan_directory(upload_root: Path, scan_id: str) -> Path:
    if not re.fullmatch(r"[A-Za-z0-9-]{8,64}", scan_id):
        raise ValueError("Invalid scan directory ID.")
    return upload_root / scan_id


def archive_path(upload_root: Path, scan_id: str) -> Path:
    return scan_directory(upload_root, scan_id) / "archive.zip"


def extraction_path(upload_root: Path, scan_id: str) -> Path:
    return scan_directory(upload_root, scan_id) / "workspace"


def cleanup_scan_files(upload_root: Path, scan_id: str) -> None:
    target = scan_directory(upload_root, scan_id)
    cleanup_workspace(target)


def cleanup_workspace(workspace: Path) -> None:
    if workspace.is_symlink():
        workspace.unlink(missing_ok=True)
    elif workspace.exists():
        shutil.rmtree(workspace)


def sweep_scan_directories(root: Path, ttl_seconds: int, active: set[str]) -> None:
    if not root.is_dir():
        return
    cutoff = time.time() - ttl_seconds
    for item in root.iterdir():
        if item.name in active or not SCAN_DIRECTORY_ID.fullmatch(item.name):
            continue
        if not item.is_symlink() and item.is_dir() and item.stat().st_mtime < cutoff:
            cleanup_workspace(item)


def validate_zip_file(path: Path, config: Settings) -> None:
    if not path.is_file():
        raise UploadRejected("The uploaded archive could not be read.")
    size = path.stat().st_size
    if size <= 0:
        raise UploadRejected("The uploaded archive is empty.")
    if size > config.max_upload_size:
        raise UploadRejected("File exceeds the maximum upload size.", 413)
    with path.open("rb") as handle:
        header = handle.read(8)
    if not has_zip_magic(header):
        raise UploadRejected("The uploaded file is not a ZIP archive.")
    try:
        with zipfile.ZipFile(path) as archive:
            _validate_members(archive, config)
    except UploadRejected:
        raise
    except zipfile.BadZipFile as exc:
        raise UploadRejected("The uploaded file is not a valid ZIP archive.") from exc
    except Exception as exc:
        raise UploadRejected("The uploaded archive could not be inspected.") from exc


def safe_extract(archive_file: Path, destination: Path, config: Settings) -> list[str]:
    """Extract a validated archive into destination. Uploaded files are never executed."""
    destination.mkdir(parents=True, exist_ok=True)
    root = destination.resolve()
    extracted: list[str] = []
    total_written = 0
    try:
        with zipfile.ZipFile(archive_file) as archive:
            members = _validate_members(archive, config)
            for info in members:
                if info.is_dir():
                    target = _safe_member_path(root, info.filename)
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                relative = _relative_name(info.filename)
                target = _safe_member_path(root, info.filename)
                target.parent.mkdir(parents=True, exist_ok=True)
                written = _write_member(archive, info, target, config, total_written)
                total_written += written
                extracted.append(relative)
    except UploadRejected:
        cleanup_workspace(destination)
        raise
    except zipfile.BadZipFile as exc:
        cleanup_workspace(destination)
        raise UploadRejected("The uploaded file is not a valid ZIP archive.") from exc
    except Exception as exc:
        cleanup_workspace(destination)
        raise UploadRejected("The archive could not be extracted safely.") from exc
    if not extracted:
        cleanup_workspace(destination)
        raise UploadRejected("The archive does not contain any files.")
    return extracted


def _validate_members(archive: zipfile.ZipFile, config: Settings) -> list[zipfile.ZipInfo]:
    members = archive.infolist()
    if len(members) > config.max_archive_entries:
        raise UploadRejected("The archive contains too many entries.")
    total_uncompressed = 0
    total_compressed = 0
    file_count = 0
    paths: dict[str, tuple[str, bool]] = {}
    files: set[str] = set()
    for info in members:
        _reject_unsafe_member(info, config)
        relative = _relative_name(info.filename)
        parts = relative.split("/")
        for length in range(1, len(parts) + 1):
            name = "/".join(parts[:length])
            key = name.casefold()
            entry = (name, length < len(parts) or info.is_dir())
            if paths.setdefault(key, entry) != entry:
                raise UploadRejected("The archive contains conflicting entry names.")
        if info.is_dir():
            continue
        if key in files:
            raise UploadRejected("The archive contains duplicate entry names.")
        files.add(key)
        file_count += 1
        total_uncompressed += info.file_size
        total_compressed += info.compress_size
        if total_uncompressed > config.max_extracted_size:
            raise UploadRejected("The archive expands beyond the extraction limit.")
    if file_count == 0:
        raise UploadRejected("The archive does not contain any files.")
    if total_compressed <= 0 and total_uncompressed > 0:
        raise UploadRejected("The archive compression metadata is invalid.")
    if total_compressed > 0 and (total_uncompressed / total_compressed) > config.max_compression_ratio:
        raise UploadRejected("The archive compression ratio exceeds the configured limit.")
    return members


def _reject_unsafe_member(info: zipfile.ZipInfo, config: Settings) -> None:
    if info.flag_bits & 0x1:
        raise UploadRejected("Encrypted archives are not supported.")
    if _is_symlink(info):
        raise UploadRejected("Archives that contain symbolic links are not supported.")
    if info.compress_type not in {zipfile.ZIP_STORED, zipfile.ZIP_DEFLATED}:
        raise UploadRejected("The archive uses an unsupported compression method.")
    if not info.is_dir() and info.file_size > config.max_entry_size:
        raise UploadRejected("An archive entry exceeds the maximum file size.")
    if not info.is_dir() and info.compress_size <= 0 < info.file_size:
        raise UploadRejected("An archive entry has invalid compression metadata.")
    if not info.is_dir() and info.compress_size > 0:
        ratio = info.file_size / info.compress_size
        if ratio > config.max_compression_ratio:
            raise UploadRejected("An archive entry exceeds the compression-ratio limit.")
    _relative_name(info.orig_filename)


def _is_symlink(info: zipfile.ZipInfo) -> bool:
    unix_mode = info.external_attr >> 16
    return stat.S_ISLNK(unix_mode)


def _relative_name(name: str) -> str:
    if not name or "\x00" in name:
        raise UploadRejected("The archive contains an invalid entry name.")
    normalized = name.replace("\\", "/")
    if normalized.startswith("/") or normalized.startswith("//"):
        raise UploadRejected("The archive contains an absolute path.")
    if len(normalized) >= 2 and normalized[1] == ":":
        raise UploadRejected("The archive contains an absolute path.")
    parts = []
    for part in normalized.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            raise UploadRejected("The archive contains a path-traversal entry.")
        if part.endswith(" ") or part.endswith("."):
            raise UploadRejected("The archive contains an unsafe entry name.")
        if WINDOWS_DEVICES.fullmatch(part.split(".", 1)[0].rstrip()):
            raise UploadRejected("The archive contains a reserved device name.")
        if part.casefold() == ".git" or re.fullmatch(r"(?i)git~[0-9]+", part):
            raise UploadRejected("The archive contains Git metadata.")
        if any(ord(character) < 32 or character in ':<>|"*?' for character in part):
            raise UploadRejected("The archive contains an invalid entry name.")
        parts.append(part)
    if not parts:
        raise UploadRejected("The archive contains an invalid entry name.")
    if len(parts) > 20:
        raise UploadRejected("The archive entry path is too deep.")
    relative = "/".join(parts)
    if len(relative) > 512:
        raise UploadRejected("The archive entry path is too long.")
    return relative


def _safe_member_path(root: Path, name: str) -> Path:
    relative = _relative_name(name)
    candidate = (root / Path(*relative.split("/"))).resolve()
    if candidate != root and root not in candidate.parents:
        raise UploadRejected("The archive contains a path-traversal entry.")
    return candidate


def _write_member(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    target: Path,
    config: Settings,
    already_written: int,
) -> int:
    written = 0
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    if os.name == "nt":
        flags |= os.O_BINARY
    if hasattr(os, "O_NOFOLLOW"):
        flags |= os.O_NOFOLLOW
    descriptor = os.open(target, flags, 0o600)
    try:
        with archive.open(info, "r") as source, os.fdopen(descriptor, "wb") as output:
            descriptor = None
            while True:
                chunk = source.read(READ_CHUNK)
                if not chunk:
                    break
                written += len(chunk)
                if written > config.max_entry_size or already_written + written > config.max_extracted_size:
                    raise UploadRejected("The archive expands beyond the extraction limit.")
                output.write(chunk)
    finally:
        if descriptor is not None:
            os.close(descriptor)
    if written != info.file_size:
        raise UploadRejected("An archive entry differs from its declared size.")
    return written
