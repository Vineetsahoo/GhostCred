"""FastAPI app: local findings UI. Never renders or stores a raw secret."""
from __future__ import annotations

import threading
import time
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from starlette.concurrency import run_in_threadpool

from ghostcred.app.scanning import run_scan
from ghostcred.app.store import Store

_HERE = Path(__file__).parent
STATUSES = ("new", "open", "gone", "rotated")


def create_app(store: Store, roots: list[str], token: str, global_configs: bool = True) -> FastAPI:
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    app.state.scan_lock = threading.Lock()
    app.mount("/static", StaticFiles(directory=_HERE / "static"), name="static")
    templates = Jinja2Templates(directory=_HERE / "templates")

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
