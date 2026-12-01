from app.core.config import settings
from app.database.memory import MemoryRepository, ScanRepository
from app.database.mongodb import MongoRepository

_repository: ScanRepository | None = None


def get_repository() -> ScanRepository:
    global _repository
    if _repository is None:
        if settings.repository_backend == "memory":
            _repository = MemoryRepository()
        else:
            _repository = MongoRepository()
    return _repository


def set_repository(repository: ScanRepository | None) -> None:
    global _repository
    _repository = repository
