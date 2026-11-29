import re
from typing import Literal

from fastapi import APIRouter
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, Response

from app.api.responses import success
from app.core.exceptions import AppError
from app.services.report_service import generate_pdf_report
from app.services.scan_service import get_scan_service

router = APIRouter(prefix="/scans", tags=["reports"])


@router.get("/{scan_id}/report")
async def get_report(
    scan_id: str,
    format: Literal["json", "pdf"] | None = None,
):
    report = await get_scan_service().get_report(scan_id)
    if format is None:
        return success(report)

    safe_id = re.sub(r"[^A-Za-z0-9_-]", "_", scan_id)[:64]
    headers = {"Content-Disposition": f'attachment; filename="threattrace-{safe_id}.{format}"'}
    if format == "json":
        return JSONResponse(report, headers=headers)
    try:
        pdf = await run_in_threadpool(generate_pdf_report, report)
    except ImportError as exc:
        raise AppError("PDF generation is unavailable.", 503) from exc
    return Response(pdf, media_type="application/pdf", headers=headers)
