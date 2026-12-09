"""FastAPI application entrypoint for TRACE — Intelligent Recovery Network."""

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.base import BaseHTTPMiddleware

from app.agents.orchestrator import RecoveryOrchestrator
from app.config import get_settings
from app.repositories.store import BaseStore, create_store
from app.routes.api import router as api_router

BASE_DIR = Path(__file__).resolve().parent.parent
TEMPLATES_DIR = BASE_DIR / "templates"
STATIC_DIR = BASE_DIR / "static"


class SecurityHeadersMiddleware(BaseHTTPMiddleware):
    """Apply baseline HTTP security headers across all responses."""

    async def dispatch(self, request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; "
            "style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; "
            "font-src 'self' https://fonts.gstatic.com; "
            "img-src 'self' data: blob:; "
            "script-src 'self'; "
            "connect-src 'self';"
        )
        return response


def create_app(store: BaseStore | None = None) -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title=f"{settings.app_name} — {settings.app_descriptor}",
        version="1.0.0",
        docs_url="/api/docs" if settings.app_env != "production" else None,
        redoc_url=None,
    )
    app.add_middleware(SecurityHeadersMiddleware)

    active_store = store if store is not None else create_store()
    app.state.store = active_store
    app.state.orchestrator = RecoveryOrchestrator(active_store)

    app.include_router(api_router)
    if STATIC_DIR.exists():
        app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

    @app.get("/", response_class=HTMLResponse)
    def serve_index() -> HTMLResponse:
        index_path = TEMPLATES_DIR / "index.html"
        if not index_path.exists():
            return HTMLResponse("<h1>TRACE</h1><p>Frontend template not found.</p>", status_code=200)
        return HTMLResponse(index_path.read_text(encoding="utf-8"))

    @app.exception_handler(Exception)
    async def safe_unhandled_error(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse(
            status_code=500,
            content={"detail": "An internal error occurred. Please retry."},
        )

    return app


app = create_app()
