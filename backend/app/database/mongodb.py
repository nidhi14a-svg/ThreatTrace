import logging

from pymongo import ReturnDocument
from motor.motor_asyncio import AsyncIOMotorClient

from app.core.config import settings
from app.core.exceptions import PersistenceError
from app.services.finding_filters import finding_matches

logger = logging.getLogger(__name__)

_client: AsyncIOMotorClient | None = None


def get_client() -> AsyncIOMotorClient:
    global _client
    if _client is None:
        _client = AsyncIOMotorClient(
            settings.mongodb_uri,
            connect=False,
            serverSelectionTimeoutMS=settings.mongodb_timeout_ms,
            uuidRepresentation="standard",
        )
    return _client


def get_database():
    return get_client()[settings.database_name]


class MongoRepository:
    """Motor-backed persistence for scans, findings, and reports."""

    def __init__(self) -> None:
        self.client = get_client()
        self.database = self.client[settings.database_name]

    async def ensure_ready(self) -> None:
        await self.database.scans.create_index("scan_id", unique=True)
        await self.database.findings.create_index("scan_id")
        await self.database.reports.create_index("scan_id", unique=True)
        for collection in (self.database.scans, self.database.findings, self.database.reports):
            await collection.create_index("_expires_at", expireAfterSeconds=0)

    async def ping(self) -> bool:
        await self.client.admin.command("ping")
        return True

    async def close(self) -> None:
        global _client
        self.client.close()
        if _client is self.client:
            _client = None

    async def insert_scan(self, document: dict) -> None:
        try:
            await self.database.scans.insert_one(dict(document))
        except Exception as exc:
            logger.error("Unable to insert scan %s: %s", document.get("scan_id"), type(exc).__name__)
            raise PersistenceError from exc

    async def get_scan(self, scan_id: str) -> dict | None:
        try:
            return await self.database.scans.find_one({"scan_id": scan_id}, {"_id": 0})
        except Exception as exc:
            logger.error("Unable to read scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc

    async def list_scans(self, *, limit: int = 50, offset: int = 0, status: str | None = None) -> list[dict]:
        query: dict = {}
        if status:
            query["status"] = status
        try:
            cursor = (
                self.database.scans.find(query, {"_id": 0})
                .sort("created_at", -1)
                .skip(max(0, offset))
                .limit(max(1, limit))
            )
            return await cursor.to_list(length=max(1, limit))
        except Exception as exc:
            logger.error("Unable to list scans: %s", type(exc).__name__)
            raise PersistenceError from exc

    async def update_scan(self, scan_id: str, updates: dict) -> dict | None:
        try:
            return await self.database.scans.find_one_and_update(
                {"scan_id": scan_id},
                {"$set": dict(updates)},
                projection={"_id": 0},
                return_document=ReturnDocument.AFTER,
            )
        except Exception as exc:
            logger.error("Unable to update scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc

    async def delete_scan(self, scan_id: str) -> bool:
        try:
            result = await self.database.scans.delete_one({"scan_id": scan_id})
            await self.database.findings.delete_many({"scan_id": scan_id})
            await self.database.reports.delete_one({"scan_id": scan_id})
            return result.deleted_count > 0
        except Exception as exc:
            logger.error("Unable to delete scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc

    async def replace_findings(self, scan_id: str, findings: list[dict]) -> None:
        try:
            await self.database.findings.delete_many({"scan_id": scan_id})
            if not findings:
                return
            scan = await self.get_scan(scan_id)
            if scan is None:
                raise PersistenceError()
            documents = []
            for finding in findings:
                document = dict(finding)
                document["scan_id"] = scan_id
                document["_expires_at"] = scan.get("_expires_at")
                documents.append(document)
            await self.database.findings.insert_many(documents)
        except Exception as exc:
            logger.error("Unable to store findings for scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc

    async def list_findings(self, scan_id: str, filters: dict) -> list[dict]:
        try:
            cursor = self.database.findings.find({"scan_id": scan_id}, {"_id": 0})
            documents = await cursor.to_list(length=1000)
        except Exception as exc:
            logger.error("Unable to list findings for scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc
        return [document for document in documents if finding_matches(document, filters)]

    async def save_report(self, scan_id: str, report: dict) -> None:
        try:
            scan = await self.get_scan(scan_id)
            if scan is None:
                raise PersistenceError()
            await self.database.reports.replace_one(
                {"scan_id": scan_id},
                {"scan_id": scan_id, "report": report, "_expires_at": scan.get("_expires_at")},
                upsert=True,
            )
        except Exception as exc:
            logger.error("Unable to store report for scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc

    async def get_report(self, scan_id: str) -> dict | None:
        try:
            return await self.database.reports.find_one({"scan_id": scan_id}, {"_id": 0})
        except Exception as exc:
            logger.error("Unable to read report for scan %s: %s", scan_id, type(exc).__name__)
            raise PersistenceError from exc


# Compatibility names for callers that expect a module-level Motor handle.
client = get_client()
database = get_database()
