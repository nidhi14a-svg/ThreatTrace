from fastapi import APIRouter

from app.api.responses import success
from app.services.scan_service import get_scan_service

router = APIRouter(prefix="/scans", tags=["reports"])


@router.get("/{scan_id}/report")
async def get_report(scan_id: str):
    report = await get_scan_service().get_report(scan_id)
    return success(report)
