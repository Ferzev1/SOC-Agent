"""Main FastAPI application entry point for SOC-Agent."""
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path

from dotenv import load_dotenv
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from fastapi.staticfiles import StaticFiles

BASE_DIR = Path(__file__).resolve().parent.parent.parent
FRONTEND_DIR = BASE_DIR / "frontend"

load_dotenv(BASE_DIR / ".env", override=True)

from backend.api.routes import router  # noqa: E402 - .env debe cargarse antes
from backend.models.database import init_db  # noqa: E402
from backend.services.auth import ACCESS_COOKIE_NAME, is_production, validate_security_config  # noqa: E402

logger = logging.getLogger("soc_agent")

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
CONTENT_SECURITY_POLICY = (
    "default-src 'self'; "
    "script-src 'self' https://cdn.jsdelivr.net; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data: blob:; "
    "connect-src 'self'; "
    "font-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    if not os.getenv("JWT_SECRET_KEY", "").strip():
        logger.warning("JWT_SECRET_KEY no configurado: se usa una clave efímera (las sesiones no sobreviven reinicios).")
    yield


def get_allowed_origins() -> list[str]:
    """Resolve allowed CORS origins based on APP_ENV and CORS_ORIGINS."""
    raw_origins = os.getenv("CORS_ORIGINS", "").strip()
    origins = [o.strip().rstrip("/") for o in raw_origins.split(",") if o.strip()]

    if is_production():
        if "*" in origins:
            raise ValueError("Wildcard '*' is not allowed in CORS_ORIGINS in production.")
        return origins

    # Local development: default to local FastAPI origins if unset
    if not origins:
        return ["http://127.0.0.1:8000", "http://localhost:8000"]
    return [o for o in origins if o != "*"]


def create_app() -> FastAPI:
    validate_security_config()
    allowed_origins = get_allowed_origins()
    production = is_production()

    application = FastAPI(
        title="SOC-Agent",
        description="Multi-Agent SOC Alert Triage & Threat Intelligence Platform",
        version="1.1.0",
        lifespan=lifespan,
        docs_url=None if production else "/docs",
        redoc_url=None if production else "/redoc",
        openapi_url=None if production else "/openapi.json",
    )

    @application.middleware("http")
    async def security_middleware(request: Request, call_next):
        # Protección CSRF: una petición que modifica datos autenticada con cookie
        # debe proceder del propio sitio o de un origen permitido.
        if request.method in UNSAFE_METHODS and request.url.path.startswith("/api/"):
            origin = request.headers.get("origin")
            uses_cookie = request.cookies.get(ACCESS_COOKIE_NAME) and not request.headers.get("authorization")
            if origin and uses_cookie:
                own_origin = f"{request.url.scheme}://{request.url.netloc}"
                if origin.rstrip("/") not in set(allowed_origins) | {own_origin}:
                    return JSONResponse(status_code=403, content={"detail": "Origen no permitido (protección CSRF)."})

        response = await call_next(request)
        response.headers.setdefault("X-Content-Type-Options", "nosniff")
        response.headers.setdefault("X-Frame-Options", "DENY")
        response.headers.setdefault("Referrer-Policy", "no-referrer")
        response.headers.setdefault("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
        response.headers.setdefault("Content-Security-Policy", CONTENT_SECURITY_POLICY)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        if production:
            response.headers.setdefault("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    application.include_router(router)

    if FRONTEND_DIR.exists():
        application.mount("/", StaticFiles(directory=str(FRONTEND_DIR), html=True), name="frontend")

    return application


app = create_app()
