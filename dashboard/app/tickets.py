"""Ticket queries and actions for the SOC console (index `minisiem-tickets`).

Tickets are created by the detector (detector/tickets.py). This module lists
and searches them, applies analyst actions (acknowledge, status, notes,
close), and computes the dashboard stats, the ATT&CK coverage and the live
feed. Lab volumes are small, so stats are computed in Python over the tickets
in range rather than with complex aggregations.
"""
from __future__ import annotations

import datetime as dt
import statistics
from collections import Counter
from zoneinfo import ZoneInfo

from . import osclient
from .queries import TACTICS, load_rules

TICKETS = "minisiem-tickets"
LOGS = "logs-*"
OPEN = ["new", "in_progress"]
RESOLUTIONS = {"true_positive", "false_positive", "benign"}
SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3}
IST = ZoneInfo("Asia/Kolkata")
RANGES = {"24h": dt.timedelta(hours=24), "7d": dt.timedelta(days=7), "30d": dt.timedelta(days=30)}

LIST_FIELDS = ["id", "status", "severity", "rule_id", "rule_name", "risk_objects", "host",
               "assignee", "created_at", "acknowledged_at", "closed_at", "resolution",
               "first_seen", "last_seen", "event_count", "risk_score", "mitre_ids", "summary"]


def now() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc)


def iso(t: dt.datetime) -> str:
    return t.isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def _search(body: dict) -> list[dict]:
    res = osclient.search(TICKETS, body)
    return [h["_source"] for h in res.get("hits", {}).get("hits", [])]


def _all(fields=None, query=None) -> list[dict]:
    body = {"size": 10000, "query": query or {"match_all": {}}}
    if fields:
        body["_source"] = fields
    return _search(body)


# ---------------------------------------------------------------------------
# list / search / detail
# ---------------------------------------------------------------------------
def _search_clause(q: str) -> dict:
    q = q.strip()
    ci = {"case_insensitive": True}
    pat = f"*{q}*"
    return {"bool": {"should": [
        {"wildcard": {"id": {"value": pat, **ci}}},
        {"wildcard": {"rule_id": {"value": pat, **ci}}},
        {"wildcard": {"rule_name.keyword": {"value": pat, **ci}}},
        {"wildcard": {"risk_objects.value": {"value": pat, **ci}}},
        {"wildcard": {"host": {"value": pat, **ci}}},
        {"wildcard": {"mitre_ids": {"value": pat, **ci}}},
        {"match": {"summary": q}},
    ], "minimum_should_match": 1}}


def list_tickets(status: str, q: str = "", risk: str = "", technique: str = "") -> dict:
    filters = []
    if status == "open":
        filters.append({"terms": {"status": OPEN}})
    elif status == "closed":
        filters.append({"term": {"status": "closed"}})
    if q:
        filters.append(_search_clause(q))
    if risk:
        filters.append({"term": {"risk_objects.value": risk}})
    if technique:
        filters.append({"term": {"mitre_ids": technique}})
    rows = _search({"size": 1000, "_source": LIST_FIELDS + ["activity"],
                    "query": {"bool": {"filter": filters}} if filters else {"match_all": {}}})
    for t in rows:  # who closed it = author of the last "Closed as ..." entry; drop the rest
        acts = t.pop("activity", None) or []
        t["migrated"] = _migrated({"activity": acts})
        if t["status"] == "closed":
            t["closed_by"] = next((a.get("who") for a in reversed(acts)
                                   if str(a.get("text", "")).startswith("Closed")), t.get("assignee"))
    if status == "closed":
        rows.sort(key=lambda t: t.get("closed_at") or "", reverse=True)
    else:  # open first, then by severity, newest first within a severity (stable sorts)
        rows.sort(key=lambda t: t["created_at"], reverse=True)
        rows.sort(key=lambda t: (t["status"] == "closed", SEV_RANK.get(t["severity"], 9)))
    return {"tickets": rows, "counts": counts()}


def counts() -> dict:
    rows = _all(["status", "severity", "created_at"])
    open_rows = [t for t in rows if t["status"] in OPEN]
    unacked = [t for t in rows if t["status"] == "new"]
    oldest = min((t["created_at"] for t in unacked), default=None)
    return {
        "open": len(open_rows),
        "closed": sum(t["status"] == "closed" for t in rows),
        "all": len(rows),
        "new": len(unacked),
        "in_progress": sum(t["status"] == "in_progress" for t in rows),
        "open_by_severity": dict(Counter(t["severity"] for t in open_rows)),
        "oldest_unacked_at": oldest,
    }


def get_ticket(tid: str) -> dict | None:
    doc = osclient.get(TICKETS, tid)
    if not doc or not doc.get("found"):
        return None
    t = doc["_source"]
    # related tickets share an IP or device (for the attack path)
    values = [o["value"] for o in t.get("risk_objects", []) if o["type"] in ("ip", "device", "user")]
    related = []
    if values:
        related = _search({"size": 50, "_source": ["id", "rule_id", "rule_name", "severity", "status",
                                                   "risk_objects", "created_at", "summary"],
                           "query": {"bool": {"filter": [{"terms": {"risk_objects.value": values}}],
                                              "must_not": [{"term": {"id": tid}}]}},
                           "sort": [{"created_at": "asc"}]})
    return {"ticket": t, "related": related}


OBJECT_FIELD = {"ip": "source.ip", "user": "user.name", "device": "host.name"}


def evidence_all(tid: str, limit: int = 200) -> dict | None:
    """All matching log lines for the "… N more" expander: the ticket's own
    actions, for its main risk object and host, within its time span."""
    doc = osclient.get(TICKETS, tid)
    if not doc or not doc.get("found"):
        return None
    t = doc["_source"]
    otype, _, ovalue = t.get("group_key", "").split("|", 1)[-1].partition(":")
    filters = [{"range": {"@timestamp": {"gte": t["first_seen"], "lte": t["last_seen"]}}}]
    if otype in OBJECT_FIELD and ovalue:
        filters.append({"term": {OBJECT_FIELD[otype]: ovalue}})
    if t.get("host"):
        filters.append({"term": {"host.name": t["host"]}})
    actions = sorted({ln.get("action") for ln in (t.get("evidence") or {}).get("lines", []) if ln.get("action")})
    if actions:
        filters.append({"terms": {"event.action": actions}})
    res = osclient.search(LOGS, {"size": limit, "sort": [{"@timestamp": "asc"}], "track_total_hits": True,
                                 "_source": ["@timestamp", "message", "event.outcome", "event.action"],
                                 "query": {"bool": {"filter": filters}}})
    hits = res.get("hits", {})
    lines = [{"ts": h["_source"].get("@timestamp"), "line": h["_source"].get("message", ""),
              "outcome": h["_source"].get("event.outcome"), "action": h["_source"].get("event.action")}
             for h in hits.get("hits", [])]
    return {"lines": lines, "total": hits.get("total", {}).get("value", len(lines)), "limit": limit}


def risk_object_tickets(value: str) -> dict:
    rows = _search({"size": 100, "_source": ["id", "rule_id", "rule_name", "severity", "status"],
                    "query": {"bool": {"filter": [{"term": {"risk_objects.value": value}},
                                                  {"terms": {"status": OPEN}}]}}})
    return {"value": value, "open": len(rows), "tickets": rows}


# ---------------------------------------------------------------------------
# analyst actions (painless scripts keep each change atomic)
# ---------------------------------------------------------------------------
_ACT = """
if (ctx._source.activity == null) ctx._source.activity = [];
ctx._source.activity.add(['time': params.now, 'who': params.user, 'text': params.text]);
ctx._source.updated_at = params.now;
"""

_ACK = """
def s = ctx._source;
if (s.status == 'closed') { ctx.op = 'none'; return; }
if (s.status == 'new') { s.status = 'in_progress'; }
if (s.acknowledged_at == null) { s.acknowledged_at = params.now; }
s.assignee = params.user;
""" + _ACT

_STATUS = """
def s = ctx._source;
if (s.status == params.status) { ctx.op = 'none'; return; }
if (params.status == 'in_progress' && s.acknowledged_at == null) { s.acknowledged_at = params.now; }
if (params.status == 'in_progress' && s.assignee == null) { s.assignee = params.user; }
if (params.status == 'new') { s.closed_at = null; s.resolution = null; }
s.status = params.status;
""" + _ACT

_CLOSE = """
def s = ctx._source;
if (s.acknowledged_at == null) { s.acknowledged_at = params.now; }
if (s.assignee == null) { s.assignee = params.user; }
s.status = 'closed';
s.closed_at = params.now;
s.resolution = params.resolution;
""" + _ACT


def _exists(tid: str) -> bool:
    d = osclient.get(TICKETS, tid)
    return bool(d and d.get("found"))


def _run(tid, script, params) -> bool:
    if not _exists(tid):
        return False
    osclient.script_update(TICKETS, tid, script, dict(params, now=iso(now())))
    return True


def acknowledge(tid: str, user: str) -> bool:
    return _run(tid, _ACK, {"user": user, "text": "Acknowledged · status → In progress"})


def set_status(tid: str, status: str, user: str) -> bool:
    label = {"new": "New", "in_progress": "In progress"}[status]
    return _run(tid, _STATUS, {"user": user, "status": status, "text": f"Status → {label}"})


def add_note(tid: str, text: str, user: str) -> bool:
    return _run(tid, _ACT, {"user": user, "text": text})


def close(tid: str, resolution: str, note: str, user: str) -> bool:
    label = resolution.replace("_", " ").capitalize()
    text = f"Closed as {label}" + (f": {note}" if note else "")
    return _run(tid, _CLOSE, {"user": user, "resolution": resolution, "text": text})


# ---------------------------------------------------------------------------
# dashboard stats
# ---------------------------------------------------------------------------
def _buckets(start: dt.datetime, end: dt.datetime, hourly: bool) -> list[dt.datetime]:
    step = dt.timedelta(hours=1) if hourly else dt.timedelta(days=1)
    out, t = [], start
    while t < end:
        out.append(t)
        t += step
    return out


def _open_at(t, at):
    if _migrated(t):          # imported alerts were already closed; never count them as open
        return False
    c, cl = _ts(t["created_at"]), _ts(t.get("closed_at"))
    return c <= at and (cl is None or cl > at)


def _unacked_at(t, at):
    a = _ts(t.get("acknowledged_at"))
    return _open_at(t, at) and (a is None or a > at)


# Tickets imported by scripts/migrate-alerts-to-tickets.py were "acknowledged"
# and closed by the migration, not by a person, weeks after they were created.
# They are left out of time-to-acknowledge and time-to-close.
def _migrated(t) -> bool:
    return any(a.get("who") == "migration" for a in t.get("activity") or [])


def _human_ack(t) -> bool:
    return bool(t.get("acknowledged_at")) and not _migrated(t)


def _tta(t):
    a = _ts(t.get("acknowledged_at"))
    return (a - _ts(t["created_at"])).total_seconds() if a and _human_ack(t) else None


def stats(range_name: str) -> dict:
    span = RANGES.get(range_name, RANGES["7d"])
    end = now()
    start, prev = end - span, end - 2 * span
    hourly = range_name == "24h"
    rows = _all()
    in_range = [t for t in rows if _ts(t["created_at"]) >= start]
    in_prev = [t for t in rows if prev <= _ts(t["created_at"]) < start]
    closed_now = [t for t in rows if t.get("closed_at") and _ts(t["closed_at"]) >= start]
    closed_prev = [t for t in rows if t.get("closed_at") and prev <= _ts(t["closed_at"]) < start]
    acked_now = [x for x in (_tta(t) for t in rows if _human_ack(t) and _ts(t["acknowledged_at"]) >= start) if x is not None]
    acked_prev = [x for x in (_tta(t) for t in rows if _human_ack(t) and prev <= _ts(t["acknowledged_at"]) < start) if x is not None]

    bucket_starts = _buckets(start, end, hourly)
    step = dt.timedelta(hours=1) if hourly else dt.timedelta(days=1)
    ends = [b + step for b in bucket_starts]
    open_series = [sum(_open_at(t, e) for t in rows) for e in ends]
    unacked_series = [sum(_unacked_at(t, e) for t in rows) for e in ends]
    closed_series = [sum(1 for t in closed_now if b <= _ts(t["closed_at"]) < b + step) for b in bucket_starts]
    tta_series = []
    for b in bucket_starts:
        xs = [x for x in (_tta(t) for t in rows if _human_ack(t) and b <= _ts(t["acknowledged_at"]) < b + step) if x is not None]
        tta_series.append(statistics.median(xs) if xs else None)

    # KPI sparklines: always the last 7 days, one point per day, whatever the range
    days = [end - dt.timedelta(days=6 - i) for i in range(7)]          # end of each day-window
    def _med(xs):
        return statistics.median(xs) if xs else None
    spark = {
        "open": [sum(_open_at(t, d) for t in rows) for d in days],
        "unacked": [sum(_unacked_at(t, d) for t in rows) for d in days],
        "closed": [sum(1 for t in rows if t.get("closed_at") and d - dt.timedelta(days=1) <= _ts(t["closed_at"]) < d) for d in days],
        "median_tta": [_med([x for x in (_tta(t) for t in rows if _human_ack(t)
                                         and d - dt.timedelta(days=1) <= _ts(t["acknowledged_at"]) < d) if x is not None]) for d in days],
    }

    open_rows = [t for t in rows if t["status"] in OPEN]
    unacked = [t for t in rows if t["status"] == "new"]
    oldest = min((t["created_at"] for t in unacked), default=None)
    med_now = statistics.median(acked_now) if acked_now else None
    med_prev = statistics.median(acked_prev) if acked_prev else None

    risk = Counter()
    for t in in_range:
        for o in t.get("risk_objects", []):
            if o["type"] in ("ip", "user", "device"):
                risk[o["value"]] += 1

    heat = [[0] * 24 for _ in range(7)]       # weekday (Mon=0) x hour, IST
    for t in in_range:
        local = _ts(t["first_seen"]).astimezone(IST)
        heat[local.weekday()][local.hour] += 1
    hours = [sum(heat[d][h] for d in range(7)) for h in range(24)]
    busiest = None
    if sum(hours):
        best = max(range(24), key=lambda h: hours[h] + hours[(h + 1) % 24] + hours[(h + 2) % 24])
        busiest = {"start": best, "end": (best + 3) % 24}

    labels = [iso(b) for b in bucket_starts]
    return {
        "range": range_name if range_name in RANGES else "7d",
        "bucket": "hour" if hourly else "day",
        "labels": labels,
        "kpis": {
            "open": {"value": len(open_rows), "change": len(open_rows) - sum(_open_at(t, start) for t in rows),
                     "series": open_series},
            "unacked": {"value": len(unacked), "oldest_at": oldest, "series": unacked_series},
            "closed": {"value": len(closed_now), "change": len(closed_now) - len(closed_prev),
                       "series": closed_series},
            "median_tta": {"value": med_now, "change": (med_now - med_prev) if med_now is not None and med_prev is not None else None,
                           "series": tta_series, "count": len(acked_now)},
        },
        "by_severity": dict(Counter(t["severity"] for t in in_range)),
        "per_bucket": [sum(1 for t in in_range if b <= _ts(t["created_at"]) < b + step) for b in bucket_starts],
        "top_risk_objects": [{"key": k, "count": v} for k, v in risk.most_common(8)],
        "by_resolution": dict(Counter(t["resolution"] for t in closed_now if t.get("resolution"))),
        "by_rule": dict(Counter(f"{t['rule_id']} {t['rule_name']}" for t in in_range).most_common(10)),
        "by_device": dict(Counter(t.get("host") or "unknown" for t in in_range).most_common(10)),
        "heatmap": heat,
        "busiest_window": busiest,
        "spark": spark,
        "previous_period_tickets": len(in_prev),
    }


# ---------------------------------------------------------------------------
# ATT&CK coverage
# ---------------------------------------------------------------------------
def attack(range_name: str) -> dict:
    query = {"match_all": {}}
    if range_name in ("7d", "30d"):
        query = {"range": {"created_at": {"gte": iso(now() - RANGES[range_name])}}}
    rows = _all(["mitre_ids", "rule_id"], query)
    per_tech = Counter(m for t in rows for m in t.get("mitre_ids") or [])
    per_rule = Counter(t["rule_id"] for t in rows)
    rules = [r for r in load_rules() if r.get("enabled", True)]
    techs: dict[str, dict] = {}
    for r in rules:
        for m in r["mitre"]:
            e = techs.setdefault(m["id"], {"id": m["id"], "name": m["name"], "tactics": [], "rules": [],
                                           "count": per_tech.get(m["id"], 0)})
            if m["tactic"] not in e["tactics"]:
                e["tactics"].append(m["tactic"])
            if r["id"] not in e["rules"]:
                e["rules"].append(r["id"])
    tactics = []
    for tid, name in TACTICS:
        ts = sorted((t for t in techs.values() if name in t["tactics"]), key=lambda t: t["id"])
        tactics.append({"id": tid, "name": name, "techniques": ts})
    indicators = [{"id": r["id"], "name": r["name"], "count": per_rule.get(r["id"], 0)}
                  for r in rules if not r["mitre"]]
    return {"range": range_name if range_name in ("7d", "30d") else "all", "tactics": tactics,
            "covered": sum(1 for t in tactics if t["techniques"]), "total": len(tactics),
            "rule_count": len(rules), "indicators": indicators}


# ---------------------------------------------------------------------------
# live feed (one snapshot; main.py streams it as Server-Sent Events)
# ---------------------------------------------------------------------------
EVENT_FIELDS = ["@timestamp", "host.name", "event.source", "event.action", "event.outcome",
                "message", "source.ip", "user.name"]


# Events stamped in the future (logged while the host clock ran fast) would
# otherwise look like "newest" forever; the live feed ignores them.
NOT_FUTURE = {"range": {"@timestamp": {"lte": "now+1m"}}}


def live_snapshot(since_event: str | None, since_ticket: str | None) -> dict:
    t_now = now()
    rate = osclient.search(LOGS, {"size": 0, "track_total_hits": True,
                                  "query": {"range": {"@timestamp": {"gte": "now-60s", "lte": "now+1m"}}},
                                  "aggs": {"newest": {"max": {"field": "@timestamp"}}}})
    per_min = rate.get("hits", {}).get("total", {}).get("value", 0)
    newest_any = osclient.search(LOGS, {"size": 1, "_source": ["@timestamp"], "query": NOT_FUTURE,
                                        "sort": [{"@timestamp": "desc"}]}).get("hits", {}).get("hits", [])
    last_event_at = newest_any[0]["_source"]["@timestamp"] if newest_any else None

    # first snapshot: the latest 25 events whenever they happened; then only newer ones
    ev_query = {"range": {"@timestamp": {"gt": since_event, "lte": "now+1m"}}} if since_event else NOT_FUTURE
    events = [h["_source"] for h in osclient.search(LOGS, {
        "size": 25, "_source": EVENT_FIELDS, "sort": [{"@timestamp": "desc"}], "query": ev_query,
    }).get("hits", {}).get("hits", [])]

    open_t = _all(["id", "rule_id", "severity", "risk_objects", "created_at", "rule_name", "host"],
                  {"terms": {"status": OPEN}})
    tag = {}
    for t in open_t:
        for o in t.get("risk_objects", []):
            if o["type"] in ("ip", "user"):
                tag.setdefault(o["value"], (t["rule_id"], t["severity"]))
    for e in events:
        hit = tag.get(e.get("source.ip")) or tag.get(e.get("user.name"))
        if hit:
            e["rule"], e["severity"] = hit

    new_tickets = []
    if since_ticket:
        new_tickets = [t for t in open_t if t["created_at"] > since_ticket]
    attacker = None
    if open_t:
        top = osclient.search(LOGS, {"size": 0, "query": {"range": {"@timestamp": {"gte": "now-5m"}}},
                                     "aggs": {"ip": {"terms": {"field": "source.ip", "size": 1}}}})
        b = top.get("aggregations", {}).get("ip", {}).get("buckets", [])
        open_ips = {o["value"] for t in open_t for o in t.get("risk_objects", []) if o["type"] == "ip"}
        if b:
            attacker = b[0]["key"]
        elif open_ips:
            attacker = sorted(open_ips)[0]
    return {
        "time": iso(t_now),
        "events_per_min": per_min,
        "events_per_sec": round(per_min / 60, 2),
        "last_event_at": last_event_at,
        "recent_events": events,
        "new_tickets": new_tickets,
        "open_count": len(open_t),
        "attacker": attacker,
    }
