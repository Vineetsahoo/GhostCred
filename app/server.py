"""FastAPI app: local findings UI. Never renders or stores a raw secret."""
from __future__ import annotations

import secrets
import threading
import time
from pathlib import Path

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
    app.mount("/static", StaticFiles(directory=_HERE / "static"), name="static")
    templates = Jinja2Templates(directory=_HERE / "templates")

    def ok(candidate: str | None) -> bool:
        return candidate is not None and secrets.compare_digest(candidate.encode(), token.encode())

    @app.middleware("http")
    async def guard(request: Request, call_next):
        # Host check blocks DNS rebinding; token blocks other local users/pages.
        if not allow_any_host and request.headers.get("host", "").partition(":")[0] not in LOOPBACK_HOSTS:
            return PlainTextResponse("forbidden", status_code=403)
        qt = request.query_params.get("token")
        if request.method == "GET" and ok(qt):
            resp = RedirectResponse(request.url.path, status_code=303)
            resp.set_cookie(COOKIE, token, httponly=True, samesite="strict")
            return resp
        if not (ok(request.cookies.get(COOKIE)) or ok(request.headers.get("x-ghostcred-token"))):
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
        row = store.conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
        if row is None:
            raise HTTPException(404)
        return templates.TemplateResponse(request, "finding.html", {"f": row})

    def _finding(fid: int):
        row = store.conn.execute("SELECT * FROM findings WHERE id=?", (fid,)).fetchone()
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

    @app.post("/scan", response_class=HTMLResponse)
    async def scan(request: Request):
        if not app.state.scan_lock.acquire(blocking=False):
            raise HTTPException(409, "scan already running")
        try:
            started = time.time()
            records = await run_in_threadpool(run_scan, roots, store.salt(), global_configs)
            store.apply_scan([str(Path(r).resolve()) for r in roots], records, started, time.time() - started)
        finally:
            app.state.scan_lock.release()
        return table(request, None)

    return app
