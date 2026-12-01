from fastapi import APIRouter, Query

from app.api.responses import success
from app.core.exceptions import AppError
from app.schemas.finding import FindingConfidence
from app.services.scan_service import get_scan_service

router = APIRouter(prefix="/scans", tags=["findings"])

VALID_SEVERITIES = {"critical", "high", "medium", "low"}


@router.get("/{scan_id}/findings")
async def list_findings(
    scan_id: str,
    severity: list[str] | None = Query(default=None),
    domain: str | None = Query(default=None),
    scanner: str | None = Query(default=None),
    rule_id: str | None = Query(default=None),
    confidence: FindingConfidence | None = Query(default=None),
    file: str | None = Query(default=None),
):
    parsed_severities: list[str] = []
    for raw_item in severity or []:
        for part in raw_item.split(","):
            cleaned = part.strip().lower()
            if not cleaned:
                continue
            if cleaned not in VALID_SEVERITIES:
                raise AppError(f"Unsupported severity filter '{cleaned}'.", status_code=422)
            parsed_severities.append(cleaned)

    filters = {
        "severity": parsed_severities,
        "domain": domain.strip() if domain else None,
        "scanner": scanner.strip() if scanner else None,
        "rule_id": rule_id.strip() if rule_id else None,
        "confidence": confidence,
        "file": file.strip() if file else None,
    }
    findings = await get_scan_service().list_findings(scan_id, filters)
    return success({"scan_id": scan_id, "total": len(findings), "findings": findings})
