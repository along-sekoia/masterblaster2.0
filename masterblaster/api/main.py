"""FastAPI application factory: web UI, REST API v1, health.

Run with ``uvicorn masterblaster.api.main:create_app --factory``. Tests call ``create_app(engine=..., box=...)``.
"""
from __future__ import annotations

import logging
from contextlib import asynccontextmanager
from pathlib import Path
from urllib.parse import quote, urlsplit

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy.ext.asyncio import AsyncEngine
from starlette.middleware.sessions import SessionMiddleware

from masterblaster import __version__
from masterblaster.business.services import BusinessError, NotFound
from masterblaster.connectors import available
from masterblaster.connectors.base import ProvisioningDisabled
from masterblaster.core.access import AccessDenied
from masterblaster.core.config import load_settings
from masterblaster.core.db import make_engine, ping
from masterblaster.core.secrets import SecretBox

from . import rest, web
from .deps import LoginRequired

log = logging.getLogger("masterblaster.api")
STATUS = ((AccessDenied, 403), (NotFound, 404), (LookupError, 404), (BusinessError, 422), (ValueError, 422),
          (ProvisioningDisabled, 409), (RuntimeError, 502))


def _status_for(exc: Exception) -> int:
    return next((code for cls, code in STATUS if isinstance(exc, cls)), 500)


def create_app(*, engine: AsyncEngine | None = None, box: SecretBox | None = None, secret_key: str | None = None,
               cookie_secure: bool | None = None) -> FastAPI:
    settings = None if (engine and box and secret_key) else load_settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        owns_engine = app.state.engine is None
        if owns_engine:
            app.state.engine = make_engine(settings.database_url)
        yield
        if owns_engine:
            await app.state.engine.dispose()

    app = FastAPI(title="MasterBlaster 2.0", version=__version__, lifespan=lifespan, docs_url="/api/docs",
                  openapi_url="/api/openapi.json", redoc_url=None)
    app.state.engine = engine
    app.state.box = box or SecretBox(settings.encryption_keys)
    app.add_middleware(SessionMiddleware, secret_key=secret_key or settings.app_secret_key,
                       session_cookie="mb2_session", max_age=12 * 3600, same_site="lax",
                       https_only=settings.cookie_secure if cookie_secure is None else cookie_secure)
    app.mount("/static", StaticFiles(directory=str(Path(__file__).parent / "static")), name="static")
    app.include_router(rest.router)
    app.include_router(web.router)

    @app.get("/healthz", include_in_schema=False)
    async def healthz():
        try:
            await ping(app.state.engine)
        except Exception as exc:  # noqa: BLE001 - report, don't crash the probe
            return JSONResponse({"status": "error", "database": type(exc).__name__}, status_code=503)
        return {"status": "ok"}

    @app.get("/api/v1/version")
    async def version():
        return {"product": "masterblaster", "version": __version__, "connectors": available()}

    @app.exception_handler(LoginRequired)
    async def login_required(request: Request, exc: LoginRequired):
        if request.method != "GET":
            return RedirectResponse("/login", status_code=303)
        target = request.url.path + (f"?{request.url.query}" if request.url.query else "")
        return RedirectResponse(f"/login?next={quote(target)}", status_code=303)

    async def problem(request: Request, status: int, detail: str):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": detail}, status_code=status)
        if request.method == "POST" and status != 500:
            # form error: back to the page the form was on (same site only), with the message
            ref = urlsplit(request.headers.get("referer", ""))
            same_site = not ref.netloc or ref.netloc == request.url.netloc
            dest = ref.path + (f"?{ref.query}" if ref.query else "") if same_site and ref.path.startswith("/") else "/"
            request.session["flash"] = {"kind": "error", "text": detail}
            return RedirectResponse(dest, status_code=303)
        return web.templates.TemplateResponse(request, "error.html", {"ctx": None, "status": status, "detail": detail,
                                                                      "csrf": "", "flash": None},
                                              status_code=status)

    @app.exception_handler(HTTPException)
    async def http_error(request: Request, exc: HTTPException):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": exc.detail}, status_code=exc.status_code, headers=exc.headers)
        return await problem(request, exc.status_code, str(exc.detail))

    @app.exception_handler(RequestValidationError)
    async def invalid(request: Request, exc: RequestValidationError):
        if request.url.path.startswith("/api/"):
            return JSONResponse({"detail": jsonable_errors(exc)}, status_code=422)
        return await problem(request, 422, "Some fields are missing or invalid.")

    async def domain_error(request: Request, exc: Exception):
        status = _status_for(exc)
        if status >= 500:
            log.warning("%s %s failed: %s: %s", request.method, request.url.path, type(exc).__name__, exc)
        return await problem(request, status, str(exc))

    # NotFound and BusinessError are ValueError/LookupError subclasses; RuntimeError covers connector failures
    # (SIEM unreachable, rejected, writes disabled): shown as a message, never as a crash page
    for cls in (AccessDenied, LookupError, ValueError, RuntimeError):
        app.add_exception_handler(cls, domain_error)

    return app


def jsonable_errors(exc: RequestValidationError) -> list[dict]:
    return [{k: (str(val) if k == "ctx" else val) for k, val in e.items() if k != "input"} for e in exc.errors()]
