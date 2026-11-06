"""Mini SIEM dashboard API + static frontend (Stage 7).

FastAPI serves a small JSON API under /api that queries OpenSearch, and serves
the static Chart.js frontend from /static (with index.html at /).
"""
from __future__ import annotations

import pathlib

from fastapi import FastAPI, HTTPException, Query
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles

from . import queries

BASE = pathlib.Path(__file__).resolve().parent.parent
STATIC = BASE / "static"

app = FastAPI(title="Mini SIEM dashboard", version="0.7")

VALID_STATUS = {"new", "acknowledged", "closed"}


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/overview")
def overview(range: str = Query("1h")):
    return queries.overview(range)


@app.get("/api/filters")
def filters():
    return queries.filter_values()


@app.get("/api/events")
def events(
    range: str = Query("1h"),
    host: str = "", source_ip: str = "", user: str = "",
    action: str = "", outcome: str = "", source: str = "",
    q: str = "", frm: int = Query(0, alias="from"), size: int = 50,
):
    size = max(1, min(size, 500))
    flt = {
        "host.name": host, "source.ip": source_ip, "user.name": user,
        "event.action": action, "event.outcome": outcome, "event.source": source,
    }
    return queries.events(flt, range, q, frm, size)


@app.get("/api/alerts")
def alerts(status: str = "", severity: str = "", size: int = 100):
    return queries.alerts(status, severity, max(1, min(size, 500)))


@app.get("/api/alerts/{alert_id}")
def alert_detail(alert_id: str):
    detail = queries.alert_detail(alert_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="alert not found")
    return detail


@app.post("/api/alerts/{alert_id}/status")
def set_status(alert_id: str, status: str = Query(...)):
    if status not in VALID_STATUS:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUS)}")
    if not queries.set_alert_status(alert_id, status):
        raise HTTPException(status_code=404, detail="alert not found")
    return {"ok": True, "id": alert_id, "status": status}


# ---- static frontend ------------------------------------------------------
@app.get("/")
def index():
    # never cache the HTML shell, so updated ?v= asset tags always take effect
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})


app.mount("/static", StaticFiles(directory=STATIC), name="static")
