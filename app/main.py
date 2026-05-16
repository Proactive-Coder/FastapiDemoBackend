from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from pydantic import ValidationError
import time
import logging

from app.config import settings
from app.api.v1 import api_router
from app.db.session import engine
from app.db.session import Base

# Import all models so SQLAlchemy registers them before create_all
import app.models.user  # noqa: F401

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


def create_application() -> FastAPI:
    app = FastAPI(
        title=settings.APP_NAME,
        version=settings.APP_VERSION,
        description="""
## Production-grade Auth API

### Features
- ✅ User registration with strong password policy
- ✅ Login by **email** or **username**
- ✅ JWT access + refresh tokens
- ✅ Timing-safe authentication (prevents user enumeration)
- ✅ Account active/inactive status
- ✅ UUID primary keys
- ✅ CORS, Trusted Host middleware

### Flow
1. `POST /api/v1/auth/register` → create account
2. `POST /api/v1/auth/login` → get tokens
3. `GET  /api/v1/auth/me` → protected route (send `Authorization: Bearer <access_token>`)
4. `POST /api/v1/auth/refresh` → renew access token using refresh token
        """,
        openapi_url="/api/v1/openapi.json",
        docs_url="/api/v1/docs",
        redoc_url="/api/v1/redoc",
    )

    # ── Middleware ─────────────────────────────────────────────────────────────
    app.add_middleware(
        CORSMiddleware,
        allow_origins=settings.ALLOWED_ORIGINS,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["Authorization", "Content-Type"],
    )

    # Reject requests with unexpected Host headers (prevents Host header injection)
    if not settings.DEBUG:
        app.add_middleware(
            TrustedHostMiddleware,
            allowed_hosts=["*"],  # Replace with your actual domain in production
        )

    # ── Request Timing Middleware ──────────────────────────────────────────────
    @app.middleware("http")
    async def add_process_time_header(request: Request, call_next):
        start = time.perf_counter()
        response = await call_next(request)
        elapsed = time.perf_counter() - start
        response.headers["X-Process-Time"] = f"{elapsed:.4f}s"
        return response

    # ── Global Exception Handlers ──────────────────────────────────────────────
    @app.exception_handler(ValidationError)
    async def pydantic_validation_handler(request: Request, exc: ValidationError):
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_ENTITY,
            content={"detail": "Validation error", "errors": exc.errors()},
        )

    # ── Routes ─────────────────────────────────────────────────────────────────
    app.include_router(api_router)

    @app.get("/", tags=["Root"])
    def read_root():
        return {
            "message": "Welcome to the FastAPI Auth API",
            "docs": "/docs",
            "health": "/health"
        }

    # ── Health Check ───────────────────────────────────────────────────────────
    @app.get("/health", tags=["Health"], include_in_schema=False)
    def health():
        return {"status": "ok", "version": settings.APP_VERSION}

    # ── DB Tables ──────────────────────────────────────────────────────────────
    # In production use Alembic migrations instead of create_all
    @app.on_event("startup")
    def create_tables():
        logger.info("Creating database tables...")
        Base.metadata.create_all(bind=engine)
        logger.info("Database ready.")

    return app


app = create_application()