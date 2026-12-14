"""FastAPI app: local findings UI. Never renders or stores a raw secret."""
from __future__ import annotations

import logging
import secrets
import threading
import time
from pathlib import Path
from urllib.parse import urlparse

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, PlainTextResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from ghostcred.app.rotation_guides import guide_for
from ghostcred.app.scanning import run_scan
from ghostcred.app.store import Store

_HERE = Path(__file__).parent
STATUSES = ("new", "open", "gone", "rotated")
COOKIE = "ghostcred_token"
LOOPBACK_HOSTS = ("127.0.0.1", "localhost")


def create_app(store: Store, roots: list[str], token: str, global_configs: bool = True,
               allow_any_host: bool = False) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.scan_lock = threading.Lock()
    # The URL token only bootstraps a session: the cookie holds a different value, and in loopback mode
    # the URL token works once. With --allow-network the password stays the token (reusable).
    app.state.session = token if allow_any_host else secrets.token_urlsafe(24)
    nonce_used = False
    app.mount("/static", StaticFiles(directory=_HERE / "static"), name="static")
    templates = Jinja2Templates(directory=_HERE / "templates")
    templates.env.filters["when"] = lambda ts: time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(float(ts or 0)))

    def same(candidate: str | None, expected: str) -> bool:
        return candidate is not None and secrets.compare_digest(candidate.encode(), expected.encode())

    @app.middleware("http")
    async def guard(request: Request, call_next):
        nonlocal nonce_used
        # Host check blocks DNS rebinding; token/session blocks other local users and pages.
        if not allow_any_host and request.headers.get("host", "").partition(":")[0] not in LOOPBACK_HOSTS:
            return PlainTextResponse("forbidden", status_code=403)
        if request.method == "GET" and same(request.query_params.get("token"), token) and not (nonce_used and not allow_any_host):
            nonce_used = True
            resp = RedirectResponse(request.url.path, status_code=303)
            resp.set_cookie(COOKIE, app.state.session, httponly=True, samesite="strict")
            return resp
        if not (same(request.cookies.get(COOKIE), app.state.session)
                or same(request.headers.get("x-ghostcred-token"), app.state.session)):
            return PlainTextResponse("forbidden", status_code=403)
        if request.method not in ("GET", "HEAD", "OPTIONS"):
            # SameSite ignores ports, so a page on another local port could still POST: require same origin.
            origin = request.headers.get("origin")
            if origin and urlparse(origin).netloc != request.headers.get("host"):
                return PlainTextResponse("forbidden", status_code=403)
            if request.headers.get("sec-fetch-site", "same-origin") not in ("same-origin", "none"):
                return PlainTextResponse("forbidden", status_code=403)
        return await call_next(request)

    def table(request: Request, status: str | None) -> HTMLResponse:
        status = status if status in STATUSES else None
        return templates.TemplateResponse(
            request, "_table.html", {"findings": store.list_findings(status), "status": status}
        )

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request, status: str | None = None):
        status = status if status in STATUSES else None
        return templates.TemplateResponse(
            request, "findings.html",
            {"findings": store.list_findings(status), "status": status, "statuses": STATUSES},
        )

    @app.get("/findings/{fid}", response_class=HTMLResponse)
    def detail(request: Request, fid: int):
        return templates.TemplateResponse(request, "finding.html", {"f": _finding(fid)})

    def _finding(fid: int):
        row = store.get_finding(fid)
        if row is None:
            raise HTTPException(404)
        return row

    @app.get("/findings/{fid}/rotate", response_class=HTMLResponse)
    def rotate(request: Request, fid: int):
        row = _finding(fid)
        return templates.TemplateResponse(request, "rotate.html", {"f": row, "g": guide_for(row["provider"])})

    @app.post("/findings/{fid}/rotated")
    def rotated(fid: int):
        _finding(fid)
        store.mark_rotated(fid)
        return RedirectResponse(f"/findings/{fid}", status_code=303)

    def _err(message: str, code: int) -> HTMLResponse:
        return HTMLResponse(f'<p class="err" role="alert">{message}</p>', status_code=code)

    @app.post("/scan", response_class=HTMLResponse)
    async def scan(request: Request):
        if not app.state.scan_lock.acquire(blocking=False):
            return _err("A scan is already running.", 409)
        try:
            started = time.time()
            records = await run_in_threadpool(run_scan, roots, store.salt(), global_configs)
            resolved = [str(Path(r).resolve()) for r in roots]
            await run_in_threadpool(store.apply_scan, resolved, records, started, time.time() - started, global_configs)
        except Exception as exc:  # keep the message generic: engine errors can carry paths
            logging.getLogger("ghostcred.app").error("scan failed: %s", type(exc).__name__)
            return _err(f"Scan failed ({type(exc).__name__}). Findings were not changed.", 500)
        finally:
            app.state.scan_lock.release()
        return table(request, None)

    return app
