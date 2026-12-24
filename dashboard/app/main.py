"""Mini SIEM dashboard API + static frontend.

FastAPI serves a small JSON API under /api that queries OpenSearch, and serves
the static Chart.js frontend from /static (with index.html at /).
Analysts sign in (auth.py); every triage action records who did it.
"""
from __future__ import annotations

import asyncio
import json
import pathlib

from fastapi import Body, FastAPI, HTTPException, Query, Request
from fastapi.responses import FileResponse, StreamingResponse

from . import auth, queries, tickets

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


# ---- tickets (registered before the generic /api/{kind}/... routes) ---------
def _need(ok: bool):
    if not ok:
        raise HTTPException(status_code=404, detail="ticket not found")
    return {"ok": True}


@app.get("/api/tickets")
def list_tickets(status: str = "open", q: str = "", risk: str = "", technique: str = ""):
    if status not in ("open", "closed", "all"):
        raise HTTPException(status_code=400, detail="status must be open, closed or all")
    return tickets.list_tickets(status, q[:100], risk[:200], technique[:20])


@app.get("/api/tickets/{tid}")
def get_ticket(tid: str):
    d = tickets.get_ticket(tid)
    if d is None:
        raise HTTPException(status_code=404, detail="ticket not found")
    return d


@app.get("/api/tickets/{tid}/evidence")
def ticket_evidence(tid: str):
    d = tickets.evidence_all(tid)
    if d is None:
        raise HTTPException(status_code=404, detail="ticket not found")
    return d


@app.post("/api/tickets/{tid}/ack")
def ack_ticket(request: Request, tid: str):
    return _need(tickets.acknowledge(tid, auth.current_user(request)))


@app.post("/api/tickets/{tid}/status")
def ticket_status(request: Request, tid: str, payload: dict = Body(...)):
    status = payload.get("status")
    if status == "closed":
        raise HTTPException(status_code=400, detail="use /close: closing needs a resolution")
    if status not in ("new", "in_progress"):
        raise HTTPException(status_code=400, detail="status must be new or in_progress")
    return _need(tickets.set_status(tid, status, auth.current_user(request)))


@app.post("/api/tickets/{tid}/notes")
def ticket_note(request: Request, tid: str, payload: dict = Body(...)):
    text = str(payload.get("text", "")).strip()
    if not text or len(text) > 4000:
        raise HTTPException(status_code=400, detail="note must be 1-4000 characters")
    return _need(tickets.add_note(tid, text, auth.current_user(request)))


@app.post("/api/tickets/{tid}/close")
def close_ticket(request: Request, tid: str, payload: dict = Body(...)):
    resolution = payload.get("resolution")
    if resolution not in tickets.RESOLUTIONS:
        raise HTTPException(status_code=400, detail="resolution must be true_positive, false_positive or benign")
    note = str(payload.get("note", "")).strip()[:4000]
    return _need(tickets.close(tid, resolution, note, auth.current_user(request)))


@app.get("/api/risk-objects/{value}/tickets")
def risk_object_tickets(value: str):
    return tickets.risk_object_tickets(value)


@app.get("/api/stats")
def stats(range: str = Query("7d")):
    return tickets.stats(range)


@app.get("/api/attack")
def attack(range: str = Query("30d")):
    return tickets.attack(range)


@app.get("/api/live")
async def live(request: Request):
    """Server-Sent Events: a snapshot every ~2 s (rate, new events, new tickets)."""
    async def stream():
        since_event = None
        since_ticket = tickets.iso(tickets.now())
        while not await request.is_disconnected():
            try:
                snap = await asyncio.to_thread(tickets.live_snapshot, since_event, since_ticket)
                if snap["recent_events"]:
                    since_event = snap["recent_events"][0]["@timestamp"]
                if snap["new_tickets"]:
                    since_ticket = max(t["created_at"] for t in snap["new_tickets"])
                yield f"data: {json.dumps(snap)}\n\n"
            except Exception as e:  # keep the stream alive; the UI shows "lagging"
                yield f"event: error\ndata: {json.dumps({'detail': str(e)[:200]})}\n\n"
            await asyncio.sleep(2)
    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})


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
