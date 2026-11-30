"""Main FastAPI application entry point for SOC-Agent."""
import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles

from backend.api.routes import router
from backend.models.database import init_db

BASE_DIR = Path(__file__).resolve().parent.parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

load_dotenv(BASE_DIR / ".env")


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def get_allowed_origins() -> list[str]:
    """Resolve allowed CORS origins based on APP_ENV and CORS_ORIGINS."""
    app_env = os.getenv("APP_ENV", "development").strip().lower()
    is_prod = app_env in ("production", "prod")
    raw_origins = os.getenv("CORS_ORIGINS", "").strip()

    origins = [o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()]

    if is_prod:
        if "*" in origins:
            raise ValueError("Wildcard '*' is not allowed in CORS_ORIGINS in production.")
        return origins

    # Local development: default to local FastAPI origins if unset
    if not origins:
        return ["http://127.0.0.1:8000", "http://localhost:8000"]
    return [o for o in origins if o != "*"]


def create_app() -> FastAPI:
    application = FastAPI(
        title="SOC-Agent",
        description="Multi-Agent SOC Alert Triage & Threat Intelligence Platform",
        version="1.0.0",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=get_allowed_origins(),
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    application.include_router(router)

    if FRONTEND_DIR.exists():
        application.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

    return application


app = create_app()
