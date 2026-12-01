import asyncio
import logging
from pathlib import Path

from app.core.config import Settings
from app.scanners.workspace import WorkspaceManager
from app.utils.file_utils import safe_extract

logger = logging.getLogger(__name__)


async def extract_archive(archive_file: Path, scan_id: str, config: Settings) -> Path:
    """Extract into a scan-specific workspace without following archive links."""
    manager = WorkspaceManager(config.workspace_base_dir, config.workspace_ttl_seconds)
    # The shared-volume allocator uses permissive modes for cross-UID access.
    # In-process workspaces are private to this backend process.
    scan_root = manager.ensure_base_dir() / manager.validate_workspace_id(scan_id)
    scan_root.mkdir(mode=0o700, exist_ok=False)
    destination = scan_root / "source"
    destination.mkdir(mode=0o700)
    extraction = asyncio.create_task(asyncio.to_thread(safe_extract, archive_file, destination, config))
    try:
        await asyncio.shield(extraction)
    except asyncio.CancelledError:
        await asyncio.gather(extraction, return_exceptions=True)
        raise
    archive_file.unlink()
    logger.info("Extracted archive for scan %s", scan_id)
    return destination
