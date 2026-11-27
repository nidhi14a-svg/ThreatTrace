import asyncio
import logging
from pathlib import Path

from app.core.config import Settings
from app.utils.file_utils import cleanup_workspace, extraction_path, safe_extract

logger = logging.getLogger(__name__)


async def extract_archive(archive_file: Path, scan_id: str, config: Settings) -> Path:
    """Extract into a scan-specific workspace without following archive links."""
    destination = extraction_path(Path(config.upload_directory), scan_id)
    cleanup_workspace(destination)
    await asyncio.to_thread(safe_extract, archive_file, destination, config)
    logger.info("Extracted archive for scan %s", scan_id)
    return destination
