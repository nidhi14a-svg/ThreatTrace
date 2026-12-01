from typing import Literal

from fastapi import APIRouter, BackgroundTasks, File, Query, UploadFile
from fastapi.responses import JSONResponse

from app.api.responses import success
from app.core.config import settings
from app.services.scan_service import get_scan_service

router = APIRouter(prefix="/scans", tags=["scans"])


@router.post("")
async def create_scan(background_tasks: BackgroundTasks, file: UploadFile = File(...)):
    scan = await get_scan_service().create_scan(file, background_tasks=background_tasks)
    status_code = 201 if settings.scan_inline else 202
    message = "Scan processed" if settings.scan_inline else "Scan upload accepted"
    return JSONResponse(status_code=status_code, content=success(scan, message=message))


@router.get("")
async def list_scans(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    status: Literal["pending", "processing", "completed", "failed"] | None = Query(default=None),
):
    scans = await get_scan_service().list_scans(limit=limit, offset=offset, status=status)
    return success({"scans": scans, "total": len(scans)})


@router.get("/{scan_id}")
async def get_scan(scan_id: str):
    scan = await get_scan_service().get_scan(scan_id)
    return success(scan)


@router.delete("/{scan_id}")
async def delete_scan(scan_id: str):
    await get_scan_service().delete_scan(scan_id)
    return success({"scan_id": scan_id, "deleted": True}, message="Scan deleted")
