import copy
from datetime import datetime, timezone
from typing import Protocol

from app.services.finding_filters import finding_matches


class ScanRepository(Protocol):
    async def ensure_ready(self) -> None: ...

    async def ping(self) -> bool: ...

    async def close(self) -> None: ...

    async def insert_scan(self, document: dict) -> None: ...

    async def get_scan(self, scan_id: str) -> dict | None: ...

    async def list_scans(self, *, limit: int = 50, offset: int = 0, status: str | None = None) -> list[dict]: ...

    async def update_scan(self, scan_id: str, updates: dict) -> dict | None: ...

    async def delete_scan(self, scan_id: str) -> bool: ...

    async def replace_findings(self, scan_id: str, findings: list[dict]) -> None: ...

    async def list_findings(self, scan_id: str, filters: dict) -> list[dict]: ...

    async def save_report(self, scan_id: str, report: dict) -> None: ...

    async def get_report(self, scan_id: str) -> dict | None: ...


class MemoryRepository:
    """In-memory store used by tests and explicit non-production runs."""

    def __init__(self) -> None:
        self.scans: dict[str, dict] = {}
        self.findings: dict[str, list[dict]] = {}
        self.reports: dict[str, dict] = {}

    def clear(self) -> None:
        self.scans.clear()
        self.findings.clear()
        self.reports.clear()

    async def ensure_ready(self) -> None:
        return None

    async def ping(self) -> bool:
        return True

    async def close(self) -> None:
        return None

    async def insert_scan(self, document: dict) -> None:
        self.scans[document["scan_id"]] = copy.deepcopy(document)

    async def get_scan(self, scan_id: str) -> dict | None:
        document = self.scans.get(scan_id)
        expires_at = document.get("_expires_at") if document else None
        if expires_at and expires_at <= datetime.now(timezone.utc):
            await self.delete_scan(scan_id)
            return None
        return copy.deepcopy(document) if document else None

    async def list_scans(self, *, limit: int = 50, offset: int = 0, status: str | None = None) -> list[dict]:
        rows = [row for scan_id in tuple(self.scans) if (row := await self.get_scan(scan_id)) is not None]
        if status:
            rows = [row for row in rows if row.get("status") == status]
        rows.sort(key=lambda row: str(row.get("created_at") or ""), reverse=True)
        sliced = rows[max(0, offset) : max(0, offset) + max(1, limit)]
        return [copy.deepcopy(row) for row in sliced]

    async def update_scan(self, scan_id: str, updates: dict) -> dict | None:
        current = self.scans.get(scan_id)
        if current is None:
            return None
        current.update(copy.deepcopy(updates))
        return copy.deepcopy(current)

    async def delete_scan(self, scan_id: str) -> bool:
        existed = scan_id in self.scans
        self.scans.pop(scan_id, None)
        self.findings.pop(scan_id, None)
        self.reports.pop(scan_id, None)
        return existed

    async def replace_findings(self, scan_id: str, findings: list[dict]) -> None:
        stored = []
        for finding in findings:
            document = copy.deepcopy(finding)
            document["scan_id"] = scan_id
            stored.append(document)
        self.findings[scan_id] = stored

    async def list_findings(self, scan_id: str, filters: dict) -> list[dict]:
        rows = self.findings.get(scan_id, [])
        return [copy.deepcopy(row) for row in rows if finding_matches(row, filters)]

    async def save_report(self, scan_id: str, report: dict) -> None:
        self.reports[scan_id] = {"scan_id": scan_id, "report": copy.deepcopy(report)}

    async def get_report(self, scan_id: str) -> dict | None:
        document = self.reports.get(scan_id)
        return copy.deepcopy(document) if document else None
