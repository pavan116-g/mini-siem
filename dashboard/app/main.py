"""Mini SIEM dashboard API + static frontend.

FastAPI serves a small JSON API under /api that queries OpenSearch, and serves
the static Chart.js frontend from /static (with index.html at /).
Analysts sign in (auth.py); every triage action records who did it.
"""
from __future__ import annotations

import pathlib

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse

from . import auth, queries

BASE = pathlib.Path(__file__).resolve().parent.parent
STATIC = BASE / "static"

app = FastAPI(title="Mini SIEM dashboard", version="0.9")
auth.install(app, STATIC)

VALID_STATUS = {"new", "acknowledged", "closed"}


def _kind(kind: str) -> str:
    if kind not in queries.KINDS:
        raise HTTPException(status_code=404, detail="unknown kind")
    return kind


@app.get("/api/health")
def health():
    return {"ok": True}


@app.get("/api/me")
def me(request: Request):
    return {"user": auth.current_user(request)}


@app.get("/api/overview")
def overview(range: str = Query("1h")):
    return queries.overview(range)


@app.get("/api/metrics")
def metrics(range: str = Query("24h")):
    return queries.metrics(range)


@app.get("/api/mitre")
def mitre(range: str = Query("7d")):
    return queries.mitre(range)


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


@app.get("/api/incidents")
def incidents(status: str = "", severity: str = "", size: int = 100):
    return queries.incidents(status, severity, max(1, min(size, 500)))


@app.get("/api/incidents/{inc_id}")
def incident_detail(inc_id: str):
    detail = queries.incident_detail(inc_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="incident not found")
    return detail


# ---- triage (kind = alerts | incidents) -------------------------------------
@app.post("/api/{kind}/{doc_id}/status")
def set_status(request: Request, kind: str, doc_id: str, status: str = Query(...)):
    if status not in VALID_STATUS:
        raise HTTPException(status_code=400, detail=f"status must be one of {sorted(VALID_STATUS)}")
    if not queries.set_status(_kind(kind), doc_id, status, auth.current_user(request)):
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True, "id": doc_id, "status": status}


@app.post("/api/{kind}/{doc_id}/assign")
def assign(request: Request, kind: str, doc_id: str, assignee: str = Query("")):
    user = auth.current_user(request)
    who = user if assignee == "me" else assignee.strip()[:64]
    if not queries.assign(_kind(kind), doc_id, who or None, user):
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True, "assignee": who or None}


@app.post("/api/{kind}/{doc_id}/notes")
def add_note(request: Request, kind: str, doc_id: str, payload: dict = Body(...)):
    text = str(payload.get("text", "")).strip()
    if not text:
        raise HTTPException(status_code=400, detail="note text is empty")
    if len(text) > 4000:
        raise HTTPException(status_code=400, detail="note is longer than 4000 characters")
    if not queries.add_note(_kind(kind), doc_id, text, auth.current_user(request)):
        raise HTTPException(status_code=404, detail="not found")
    return {"ok": True}


# ---- static frontend ------------------------------------------------------
@app.get("/")
def index():
    # never cache the HTML shell, so updated ?v= asset tags always take effect
    return FileResponse(STATIC / "index.html", headers={"Cache-Control": "no-cache"})
