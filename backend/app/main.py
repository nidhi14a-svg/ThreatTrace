import asyncio
import logging
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse

from app.api.errors import register_exception_handlers
from app.api.responses import failure, success
from app.api.router import api_router
from app.core.config import settings
from app.core.logging import configure_logging
from app.database.repository import get_repository
from app.services.scan_service import get_scan_service

logger = logging.getLogger(__name__)
configure_logging()


async def sweep_orphans() -> None:
    while True:
        try:
            get_scan_service().sweep_orphans()
        except OSError as exc:
            logger.warning("Temporary-file retention sweep failed: %s", type(exc).__name__)
        await asyncio.sleep(60)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    Path(settings.upload_directory).mkdir(parents=True, exist_ok=True)
    repo = get_repository()
    try:
        await repo.ensure_ready()
        logger.info("Repository ready (%s)", settings.repository_backend)
    except Exception as exc:
        logger.warning("Repository startup check skipped or unavailable: %s", type(exc).__name__)
    sweeper = asyncio.create_task(sweep_orphans())
    try:
        yield
    finally:
        sweeper.cancel()
        await asyncio.gather(sweeper, return_exceptions=True)
        try:
            await get_repository().close()
        except Exception as exc:
            logger.warning("Repository shutdown encountered an error: %s", type(exc).__name__)


app = FastAPI(title="ThreatTrace API", version="0.1.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origin_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
    expose_headers=["Content-Disposition"],
)

register_exception_handlers(app)
app.include_router(api_router, prefix="/api")


@app.get("/health")
@app.get("/api/health")
async def health():
    return success(
        {
            "status": "ok",
            "repository_backend": settings.repository_backend,
            "scanner_mode": settings.scanner_mode,
        }
    )


@app.get("/health/ready")
async def health_ready():
    try:
        await get_repository().ping()
    except Exception:
        return JSONResponse(status_code=503, content=failure("Database is unavailable."))
    return success({"status": "ready", "repository_backend": settings.repository_backend})
