from datetime import datetime, timezone
from typing import Literal

FindingSeverity = Literal["critical", "high", "medium", "low"]
FindingConfidence = Literal["low", "medium", "high"]


class FindingRecord:
    """Lightweight compatibility record; active persistence lives in app.database."""

    def __init__(self, finding_id: str, data: dict) -> None:
        self.finding_id = finding_id
        self.data = data
        self.created_at = datetime.now(timezone.utc)
