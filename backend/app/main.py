import asyncio
import logging
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from contextlib import asynccontextmanager, suppress
from app.core.config import settings
from app.db import db
from app.services.silent_lib import get_libsilent
from app.services.webpush import get_vapid_keys
from app.apis import auth as auth_router
from app.apis import messaging as messaging_router
from app.apis import push as push_router

logger = logging.getLogger(__name__)


async def _file_cleanup_loop():
    while True:
        try:
            deleted = await db.delete_expired_files(settings.FILE_RETENTION_HOURS)
            if deleted:
                logger.info(
                    "Cleaned up %d expired file(s) older than %d hours",
                    deleted,
                    settings.FILE_RETENTION_HOURS,
                )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            logger.error("Expired file cleanup failed: %s", exc)
        await asyncio.sleep(max(60, settings.FILE_CLEANUP_INTERVAL_SECONDS))


@asynccontextmanager
async def lifespan(app: FastAPI):
    get_libsilent()
    await db.init_db()
    await get_vapid_keys()
    cleanup_task = asyncio.create_task(_file_cleanup_loop())
    try:
        yield
    finally:
        cleanup_task.cancel()
        with suppress(asyncio.CancelledError):
            await cleanup_task


app = FastAPI(title="Silent Chat API", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

app.include_router(auth_router.router, prefix="/auth", tags=["Authentication"])
app.include_router(push_router.router, prefix="/push", tags=["Push Notifications"])
app.include_router(messaging_router.router)


@app.get("/", tags=["Health Check"])
def read_root():
    """A simple health check endpoint."""
    return {"status": "ok"}
