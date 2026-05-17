"""
PhishGuard FastAPI Application

Start with:
    uvicorn backend.app.main:app --reload --host 0.0.0.0 --port 8000
"""

import logging
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from backend.app.config import settings
from backend.app.db.database import init_db
from backend.app.services import model_service
from backend.app.api.v1 import health, scans, reports, stats

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s  %(name)-25s  %(levelname)-8s  %(message)s",
)
logger = logging.getLogger("phishguard")


@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("PhishGuard starting up …")
    init_db()
    model_service.load_model()
    logger.info("Startup complete.")
    yield
    logger.info("PhishGuard shutting down.")


app = FastAPI(
    title=settings.APP_NAME,
    description="ML-powered phishing URL detection with cyber threat intelligence.",
    version="1.0.0",
    lifespan=lifespan,
)

# ── CORS ──────────────────────────────────────────────────────────────────────
app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins_list,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ── Routers ───────────────────────────────────────────────────────────────────
prefix = settings.API_V1_PREFIX
app.include_router(health.router,  prefix=prefix, tags=["Health"])
app.include_router(scans.router,   prefix=prefix, tags=["Scans"])
app.include_router(reports.router, prefix=prefix, tags=["Reports"])
app.include_router(stats.router,   prefix=prefix, tags=["Stats"])
