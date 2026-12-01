import asyncio
import logging
from pathlib import Path

from fastapi import UploadFile

from app.core.config import Settings
from app.core.exceptions import UploadRejected
from app.utils.file_utils import (
    archive_path,
    cleanup_workspace,
    content_type_allowed,
    has_zip_magic,
    sanitize_original_filename,
    scan_directory,
    validate_zip_file,
)

logger = logging.getLogger(__name__)
CHUNK_SIZE = 1024 * 1024


async def receive_archive(upload: UploadFile, scan_id: str, config: Settings) -> tuple[Path, str]:
    """Stream an upload to disk and accept it only after ZIP safety checks pass."""
    filename = sanitize_original_filename(upload.filename)
    if not content_type_allowed(upload.content_type):
        raise UploadRejected("Only ZIP uploads are accepted.")

    root = Path(config.upload_directory)
    destination_dir = scan_directory(root, scan_id)
    destination_dir.mkdir(parents=True, mode=0o700, exist_ok=False)
    destination = archive_path(root, scan_id)
    total = 0
    magic_checked = False
    try:
        with destination.open("xb") as handle:
            while True:
                chunk = await upload.read(CHUNK_SIZE)
                if not chunk:
                    break
                if not magic_checked:
                    if not has_zip_magic(chunk):
                        raise UploadRejected("The uploaded file is not a ZIP archive.")
                    magic_checked = True
                total += len(chunk)
                if total > config.max_upload_size:
                    raise UploadRejected("File exceeds the maximum upload size.", 413)
                handle.write(chunk)
        if total <= 0:
            raise UploadRejected("The uploaded archive is empty.")
        validation = asyncio.create_task(asyncio.to_thread(validate_zip_file, destination, config))
        try:
            await asyncio.shield(validation)
        except asyncio.CancelledError:
            await asyncio.gather(validation, return_exceptions=True)
            raise
    except BaseException:
        _remove_failed_upload(destination_dir)
        raise
    logger.info("Accepted archive for scan %s (%s bytes)", scan_id, total)
    return destination, filename


def _remove_failed_upload(destination_dir: Path) -> None:
    cleanup_workspace(destination_dir)
