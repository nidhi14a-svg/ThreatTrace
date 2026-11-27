from typing import Any

from pydantic import BaseModel


class Report(BaseModel):
    scan_id: str
    report: Any | None = None


def public_report(document: dict) -> dict:
    return Report.model_validate(document).model_dump()
