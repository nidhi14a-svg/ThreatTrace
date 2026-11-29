import asyncio
import logging
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from weakref import WeakKeyDictionary, WeakValueDictionary

from fastapi import BackgroundTasks, UploadFile

from app.ai.ai_service import get_ai_service
from app.core.config import settings
from app.core.exceptions import AppError, ReportNotReadyError, ScanNotFoundError
from app.core.security import clamp_text, redact_text
from app.database.repository import get_repository
from app.schemas.finding import public_finding
from app.schemas.report import public_report
from app.schemas.scan import public_scan
from app.services.extraction_service import extract_archive
from app.services.report_service import build_report, compute_security_score, scanner_coverage, severity_counts
from app.services.scanner_adapter import run_scanners
from app.services.upload_service import receive_archive
from app.utils.file_utils import cleanup_scan_files, sweep_scan_directories

logger = logging.getLogger(__name__)


class ScanService:
    """Orchestrates upload validation, bounded extraction, scanning, AI enrichment, and persistence."""

    def __init__(self) -> None:
        self._semaphores: WeakKeyDictionary[asyncio.AbstractEventLoop, tuple[int, asyncio.Semaphore]] = (
            WeakKeyDictionary()
        )
        self._scan_locks: WeakValueDictionary[str, asyncio.Lock] = WeakValueDictionary()
        self._active_scans: set[str] = set()
        self._background_tasks: set[asyncio.Task[None]] = set()

    def _get_semaphore(self) -> asyncio.Semaphore:
        loop = asyncio.get_running_loop()
        limit = max(1, settings.max_concurrent_scans)
        entry = self._semaphores.get(loop)
        if entry is None or entry[0] != limit:
            semaphore = asyncio.Semaphore(limit)
            self._semaphores[loop] = (limit, semaphore)
            return semaphore
        return entry[1]

    def _scan_lock(self, scan_id: str) -> asyncio.Lock:
        lock = self._scan_locks.get(scan_id)
        if lock is None:
            lock = asyncio.Lock()
            self._scan_locks[scan_id] = lock
        return lock

    def sweep_orphans(self) -> None:
        for root, ttl in (
            (settings.upload_directory, settings.upload_ttl_seconds),
            (settings.workspace_base_dir, settings.workspace_ttl_seconds),
        ):
            sweep_scan_directories(Path(root), ttl, self._active_scans)

    async def create_scan(
        self,
        upload: UploadFile,
        background_tasks: BackgroundTasks | None = None,
    ) -> dict:
        scan_id = uuid.uuid4().hex
        self._active_scans.add(scan_id)
        try:
            archive_file, filename = await receive_archive(upload, scan_id, settings)
        except BaseException:
            self._active_scans.discard(scan_id)
            raise
        created_at = datetime.now(timezone.utc)
        now = created_at.isoformat()
        initial_doc = {
            "scan_id": scan_id,
            "status": "pending",
            "phase": "queued",
            "filename": filename,
            "created_at": now,
            "_expires_at": created_at + timedelta(days=30),
            "updated_at": now,
            "finding_count": 0,
            "error": None,
            "scanner_mode": settings.scanner_mode,
            "ai_status": "pending",
            "warnings": [],
            "scanner_results": [],
        }

        repo = get_repository()
        try:
            await repo.insert_scan(initial_doc)
        except BaseException:
            self._active_scans.discard(scan_id)
            cleanup_scan_files(Path(settings.upload_directory), scan_id)
            raise

        if settings.scan_inline:
            await self.process_scan(scan_id, archive_file)
            completed_doc = await repo.get_scan(scan_id)
            return public_scan(completed_doc or initial_doc)

        if background_tasks is not None:
            background_tasks.add_task(self.process_scan, scan_id, archive_file)
        else:
            task = asyncio.create_task(self.process_scan(scan_id, archive_file))
            self._background_tasks.add(task)
            task.add_done_callback(self._background_tasks.discard)

        return public_scan(initial_doc)

    async def process_scan(self, scan_id: str, archive_file: Path) -> None:
        repo = get_repository()
        upload_root = Path(settings.upload_directory)
        semaphore = self._get_semaphore()

        async with self._scan_lock(scan_id), semaphore:
            self._active_scans.add(scan_id)
            scan_started = time.perf_counter()
            try:
                existing = await repo.get_scan(scan_id)
                if existing is None:
                    logger.info("Skipping processing for deleted scan %s", scan_id)
                    return

                await repo.update_scan(
                    scan_id,
                    {"status": "processing", "phase": "extracting", "updated_at": _now()},
                )

                workspace = await extract_archive(archive_file, scan_id, settings)
                await repo.update_scan(scan_id, {"phase": "scanning", "updated_at": _now()})
                findings, warnings, scanner_summaries = await run_scanners(workspace, scan_id)
                await repo.update_scan(scan_id, {"phase": "enriching", "updated_at": _now()})
                explained_findings, ai_status = findings, "skipped_mock"
                if existing.get("scanner_mode") == "production":
                    explained_findings, ai_status = await get_ai_service().explain(findings)
                await repo.update_scan(scan_id, {"phase": "reporting", "updated_at": _now()})

                serialized_findings = [public_finding(finding.model_dump()) for finding in explained_findings]
                await repo.replace_findings(scan_id, serialized_findings)

                coverage = scanner_coverage(scanner_summaries, warnings, existing.get("scanner_mode"))
                metrics = {
                    "duration_seconds": round(time.perf_counter() - scan_started, 3),
                    "files_scanned": None,
                    "scanner_coverage": coverage,
                    "severity_counts": severity_counts(explained_findings),
                    "security_score": compute_security_score(explained_findings) if coverage == "complete" else None,
                }
                report_envelope = build_report(
                    {**existing, **metrics},
                    explained_findings,
                    ai_status=ai_status,
                    warnings=warnings,
                    scanner_results=scanner_summaries,
                )
                await repo.save_report(scan_id, report_envelope["report"])

                await repo.update_scan(
                    scan_id,
                    {
                        "status": "completed",
                        "phase": "completed",
                        "updated_at": _now(),
                        "finding_count": len(serialized_findings),
                        "error": None,
                        "ai_status": ai_status,
                        "warnings": warnings,
                        "scanner_results": [summary.model_dump() for summary in scanner_summaries],
                        **metrics,
                    },
                )
                logger.info(
                    "Completed scan %s with %s findings (ai_status=%s, duration=%.3fs, score=%s)",
                    scan_id,
                    len(serialized_findings),
                    ai_status,
                    metrics["duration_seconds"],
                    metrics["security_score"],
                )
            except Exception as exc:
                safe_error = (
                    exc.message
                    if isinstance(exc, AppError)
                    else "Scan execution failed."
                )
                safe_error = clamp_text(redact_text(safe_error), 500)
                logger.error("Scan %s failed: %s", scan_id, type(exc).__name__)
                try:
                    await repo.update_scan(
                        scan_id,
                        {
                            "status": "failed",
                            "phase": "failed",
                            "duration_seconds": round(time.perf_counter() - scan_started, 3),
                            "updated_at": _now(),
                            "error": safe_error,
                            "ai_status": "skipped_failed",
                        },
                    )
                except Exception as update_exc:
                    logger.error(
                        "Unable to mark scan %s as failed: %s",
                        scan_id,
                        type(update_exc).__name__,
                    )
            finally:
                self._active_scans.discard(scan_id)
                for root in (upload_root, Path(settings.workspace_base_dir)):
                    try:
                        cleanup_scan_files(root, scan_id)
                    except OSError as exc:
                        logger.warning("Temporary-file cleanup failed for scan %s: %s", scan_id, type(exc).__name__)

    async def get_scan(self, scan_id: str) -> dict:
        doc = await get_repository().get_scan(scan_id)
        if doc is None:
            raise ScanNotFoundError()
        return public_scan(doc)

    async def list_scans(
        self,
        *,
        limit: int = 50,
        offset: int = 0,
        status: str | None = None,
    ) -> list[dict]:
        rows = await get_repository().list_scans(limit=limit, offset=offset, status=status)
        return [public_scan(row) for row in rows]

    async def delete_scan(self, scan_id: str) -> None:
        async with self._scan_lock(scan_id):
            repo = get_repository()
            if await repo.get_scan(scan_id) is None:
                raise ScanNotFoundError()
            for root in (settings.upload_directory, settings.workspace_base_dir):
                cleanup_scan_files(Path(root), scan_id)
            self._active_scans.discard(scan_id)
            if not await repo.delete_scan(scan_id):
                raise ScanNotFoundError()

    async def list_findings(self, scan_id: str, filters: dict) -> list[dict]:
        repo = get_repository()
        scan = await repo.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError()
        rows = await repo.list_findings(scan_id, filters)
        return [public_finding(row) for row in rows]

    async def get_report(self, scan_id: str) -> dict:
        repo = get_repository()
        scan = await repo.get_scan(scan_id)
        if scan is None:
            raise ScanNotFoundError()
        status = str(scan.get("status") or "pending")
        if status != "completed":
            raise ReportNotReadyError(status)
        report_doc = await repo.get_report(scan_id)
        if report_doc is None:
            raise ReportNotReadyError(status)
        return public_report(report_doc)


_scan_service: ScanService | None = None


def get_scan_service() -> ScanService:
    global _scan_service
    if _scan_service is None:
        _scan_service = ScanService()
    return _scan_service


def set_scan_service(service: ScanService | None) -> None:
    global _scan_service
    _scan_service = service


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()
