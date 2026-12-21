"""OpenSearch query builders for the dashboard.

Kept separate from the HTTP layer (main.py) so the queries are easy to read and
test. All event queries hit `logs-*`; alert queries hit `alerts`.
"""
from __future__ import annotations

import datetime as dt
import os
import pathlib

import yaml

from . import osclient

LOGS = "logs-*"
ALERTS = "alerts"
INCIDENTS = "incidents"
KINDS = {"alerts": ALERTS, "incidents": INCIDENTS}
RULES_DIR = pathlib.Path(os.environ.get("RULES_DIR", "/app/rules"))

# Allowed dashboard time ranges -> (OpenSearch "now-X", histogram bucket size).
RANGES = {
    "15m": ("now-15m", "30s"),
    "1h": ("now-1h", "1m"),
    "24h": ("now-24h", "30m"),
    "7d": ("now-7d", "3h"),
}
DEFAULT_RANGE = "1h"
SEVERITIES = ["critical", "high", "medium", "low"]
OPEN_STATUSES = ["new", "acknowledged"]


def _range_filter(gte: str) -> dict:
    return {"range": {"@timestamp": {"gte": gte, "lte": "now"}}}


def resolve_range(name: str) -> tuple[str, str, str]:
    name = name if name in RANGES else DEFAULT_RANGE
    gte, interval = RANGES[name]
    return name, gte, interval


# ---------------------------------------------------------------------------
# overview (one call powers the top of the dashboard)
# ---------------------------------------------------------------------------
def overview(range_name: str) -> dict:
    name, gte, interval = resolve_range(range_name)
    rng = _range_filter(gte)

    events_body = {
        "size": 0,
        "query": {"bool": {"filter": [rng]}},
        "aggs": {
            "logins": {"filter": {"exists": {"field": "event.outcome"}}, "aggs": {
                "by_outcome": {"terms": {"field": "event.outcome"}}}},
            "volume": {
                "date_histogram": {"field": "@timestamp", "fixed_interval": interval,
                                   "min_doc_count": 0},
                "aggs": {
                    "failure": {"filter": {"term": {"event.outcome": "failure"}}},
                    "success": {"filter": {"term": {"event.outcome": "success"}}},
                },
            },
            "top_source_ips": {"terms": {"field": "source.ip", "size": 10}},
            "top_users": {"terms": {"field": "user.name", "size": 10}},
        },
    }
    ev = osclient.search(LOGS, events_body)
    agg = ev.get("aggregations", {})

    outcomes = {b["key"]: b["doc_count"] for b in agg["logins"]["by_outcome"]["buckets"]}
    buckets = []
    for b in agg["volume"]["buckets"]:
        fail = b["failure"]["doc_count"]
        succ = b["success"]["doc_count"]
        buckets.append({
            "t": b["key_as_string"],
            "failure": fail,
            "success": succ,
            "other": b["doc_count"] - fail - succ,
        })

    # alerts: open counts by severity
    alerts_body = {
        "size": 0,
        "query": {"bool": {"filter": [{"terms": {"status": OPEN_STATUSES}}]}},
        "aggs": {"by_sev": {"terms": {"field": "severity", "size": 10}}},
    }
    al = osclient.search(ALERTS, alerts_body)
    inc = osclient.search(INCIDENTS, {"size": 0, "query": {"bool": {"filter": [
        {"terms": {"status": OPEN_STATUSES}}]}}})
    by_sev = {s: 0 for s in SEVERITIES}
    for b in al.get("aggregations", {}).get("by_sev", {}).get("buckets", []):
        by_sev[b["key"]] = b["doc_count"]
    open_alerts = sum(by_sev.values())

    return {
        "range": name,
        "interval": interval,
        "totals": {
            "events": ev["hits"]["total"]["value"],
            "login_failure": outcomes.get("failure", 0),
            "login_success": outcomes.get("success", 0),
            "open_alerts": open_alerts,
            "open_incidents": inc.get("hits", {}).get("total", {}).get("value", 0),
        },
        "volume": buckets,
        "alerts_by_severity": by_sev,
        "top_source_ips": [
            {"key": b["key"], "count": b["doc_count"]}
            for b in agg["top_source_ips"]["buckets"]],
        "top_users": [
            {"key": b["key"], "count": b["doc_count"]}
            for b in agg["top_users"]["buckets"]],
    }


# ---------------------------------------------------------------------------
# events table (searchable / filterable)
# ---------------------------------------------------------------------------
EVENT_FIELDS = ["@timestamp", "host.name", "event.source", "event.action",
                "event.outcome", "user.name", "source.ip", "source.port",
                "destination.port", "process.name", "process.command_line",
                "process.pid", "process.tty", "process.exit_code",
                "process.working_directory",
                "url.path", "url.query", "http.request.method",
                "http.response.status_code", "user_agent.original", "message"]


def events(filters: dict, range_name: str, text: str, frm: int, size: int) -> dict:
    _, gte, _ = resolve_range(range_name)
    must = [_range_filter(gte)]
    for field_name, value in filters.items():
        if value:
            must.append({"term": {field_name: value}})
    query = {"bool": {"filter": must}}
    if text:
        query["bool"]["must"] = [{"match": {"message": text}}]

    body = {
        "from": frm, "size": size,
        "sort": [{"@timestamp": "desc"}],
        "_source": EVENT_FIELDS,
        "query": query,
    }
    res = osclient.search(LOGS, body)
    hits = res.get("hits", {})
    return {
        "total": hits.get("total", {}).get("value", 0),
        "events": [dict(h["_source"], _id=h["_id"]) for h in hits.get("hits", [])],
    }


def filter_values() -> dict:
    """Distinct hosts / actions / sources for the table's dropdowns."""
    body = {
        "size": 0,
        "aggs": {
            "hosts": {"terms": {"field": "host.name", "size": 50}},
            "actions": {"terms": {"field": "event.action", "size": 50}},
            "sources": {"terms": {"field": "event.source", "size": 50}},
        },
    }
    a = osclient.search(LOGS, body).get("aggregations", {})
    pick = lambda k: [b["key"] for b in a.get(k, {}).get("buckets", [])]
    return {"hosts": pick("hosts"), "actions": pick("actions"),
            "sources": pick("sources"), "outcomes": ["success", "failure"]}


# ---------------------------------------------------------------------------
# alerts
# ---------------------------------------------------------------------------
def alerts(status: str, severity: str, size: int) -> dict:
    must = []
    if status == "open":
        must.append({"terms": {"status": OPEN_STATUSES}})
    elif status:
        must.append({"term": {"status": status}})
    if severity:
        must.append({"term": {"severity": severity}})

    body = {
        "size": size,
        "sort": [{"last_seen": "desc"}],
        "query": {"bool": {"filter": must}} if must else {"match_all": {}},
    }
    res = osclient.search(ALERTS, body)
    return {
        "total": res["hits"]["total"]["value"],
        "alerts": [dict(h["_source"], _id=h["_id"]) for h in res["hits"]["hits"]],
    }


def alert_detail(alert_id: str) -> dict | None:
    doc = osclient.get(ALERTS, alert_id)
    if not doc or not doc.get("found"):
        return None
    src = doc["_source"]

    # related events: same identity (source.ip / user.name) around the alert window
    ident = []
    if src.get("source", {}).get("ip"):
        ident.append({"term": {"source.ip": src["source"]["ip"]}})
    if src.get("user", {}).get("name"):
        ident.append({"term": {"user.name": src["user"]["name"]}})

    related = []
    if ident:
        body = {
            "size": 100,
            "sort": [{"@timestamp": "desc"}],
            "_source": EVENT_FIELDS,
            "query": {"bool": {
                "should": ident, "minimum_should_match": 1,
                "filter": [{"range": {"@timestamp": {
                    "gte": src.get("first_seen"), "lte": src.get("last_seen"),
                }}}],
            }},
        }
        res = osclient.search(LOGS, body)
        related = [dict(h["_source"], _id=h["_id"]) for h in res["hits"]["hits"]]

    return {"alert": dict(src, _id=alert_id), "related": related}


# ---------------------------------------------------------------------------
# triage: status / assignment / notes (alerts and incidents alike)
# ---------------------------------------------------------------------------
def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


_STATUS_SCRIPT = """
def s = ctx._source;
if (s.status == params.status) { ctx.op = 'none'; return; }
s.status = params.status;
if (params.status == 'acknowledged' && s.acknowledged_at == null) s.acknowledged_at = params.now;
if (params.status == 'closed') {
  if (s.acknowledged_at == null) s.acknowledged_at = params.now;
  s.closed_at = params.now;
}
if (params.status == 'new') s.closed_at = null;
if (s.history == null) s.history = [];
s.history.add(['at': params.now, 'by': params.user, 'action': 'status -> ' + params.status]);
"""

_ASSIGN_SCRIPT = """
def s = ctx._source;
if (s.assignee == params.assignee) { ctx.op = 'none'; return; }
s.assignee = params.assignee;
if (s.history == null) s.history = [];
s.history.add(['at': params.now, 'by': params.user,
  'action': params.assignee == null ? 'unassigned' : 'assigned to ' + params.assignee]);
"""

_NOTE_SCRIPT = """
def s = ctx._source;
if (s.notes == null) s.notes = [];
s.notes.add(['at': params.now, 'by': params.user, 'text': params.text]);
"""


def _exists(index: str, doc_id: str) -> bool:
    doc = osclient.get(index, doc_id)
    return bool(doc and doc.get("found"))


def set_status(kind: str, doc_id: str, status: str, user: str) -> bool:
    index = KINDS[kind]
    if not _exists(index, doc_id):
        return False
    osclient.script_update(index, doc_id, _STATUS_SCRIPT,
                           {"status": status, "user": user, "now": _now()})
    return True


def assign(kind: str, doc_id: str, assignee: str | None, user: str) -> bool:
    index = KINDS[kind]
    if not _exists(index, doc_id):
        return False
    osclient.script_update(index, doc_id, _ASSIGN_SCRIPT,
                           {"assignee": assignee or None, "user": user, "now": _now()})
    return True


def add_note(kind: str, doc_id: str, text: str, user: str) -> bool:
    index = KINDS[kind]
    if not _exists(index, doc_id):
        return False
    osclient.script_update(index, doc_id, _NOTE_SCRIPT, {"text": text, "user": user, "now": _now()})
    return True


# ---------------------------------------------------------------------------
# incidents
# ---------------------------------------------------------------------------
def incidents(status: str, severity: str, size: int) -> dict:
    must = []
    if status == "open":
        must.append({"terms": {"status": OPEN_STATUSES}})
    elif status:
        must.append({"term": {"status": status}})
    if severity:
        must.append({"term": {"severity": severity}})
    body = {"size": size, "sort": [{"last_seen": "desc"}],
            "query": {"bool": {"filter": must}} if must else {"match_all": {}}}
    res = osclient.search(INCIDENTS, body)
    return {"total": res["hits"]["total"]["value"],
            "incidents": [dict(h["_source"], _id=h["_id"]) for h in res["hits"]["hits"]]}


def incident_detail(inc_id: str) -> dict | None:
    doc = osclient.get(INCIDENTS, inc_id)
    if not doc or not doc.get("found"):
        return None
    src = doc["_source"]
    alerts = []
    ids = src.get("alert_ids") or []
    if ids:
        res = osclient.search(ALERTS, {"size": len(ids), "sort": [{"first_seen": "asc"}],
                                       "query": {"ids": {"values": ids}}})
        alerts = [dict(h["_source"], _id=h["_id"]) for h in res["hits"]["hits"]]
    return {"incident": dict(src, _id=inc_id), "alerts": alerts}


# ---------------------------------------------------------------------------
# SOC metrics: MTTD / MTTA / MTTR
# ---------------------------------------------------------------------------
def _ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00")) if s else None


def _avg(xs):
    return round(sum(xs) / len(xs)) if xs else None


def metrics(range_name: str) -> dict:
    name, gte, _ = resolve_range(range_name)
    res = osclient.search(ALERTS, {
        "size": 5000,
        "_source": ["first_seen", "created_at", "@timestamp", "acknowledged_at",
                    "closed_at", "status", "assignee", "history"],
        "query": {"range": {"first_seen": {"gte": gte}}},
    })
    now = dt.datetime.now(dt.timezone.utc)
    detect, ack, resolve = [], [], []
    stale_new, by_analyst = 0, {}
    for h in res["hits"]["hits"]:
        a = h["_source"]
        first = _ts(a.get("first_seen"))
        created = _ts(a.get("created_at")) or _ts(a.get("@timestamp")) or first
        if a.get("created_at") and first:
            detect.append((created - first).total_seconds())
        if a.get("acknowledged_at"):
            ack.append((_ts(a["acknowledged_at"]) - created).total_seconds())
        if a.get("closed_at"):
            resolve.append((_ts(a["closed_at"]) - created).total_seconds())
        if a.get("status") == "new" and created and now - created > dt.timedelta(hours=1):
            stale_new += 1
        for ev in a.get("history") or []:
            if ev.get("action") == "status -> closed":
                by_analyst[ev.get("by") or "?"] = by_analyst.get(ev.get("by") or "?", 0) + 1
    return {
        "range": name,
        "alerts": res["hits"]["total"]["value"],
        "mttd_s": _avg(detect), "mtta_s": _avg(ack), "mttr_s": _avg(resolve),
        "acknowledged": len(ack), "closed": len(resolve),
        "unacked_over_1h": stale_new,
        "closed_by": sorted(({"key": k, "count": v} for k, v in by_analyst.items()),
                            key=lambda x: -x["count"]),
    }


# ---------------------------------------------------------------------------
# MITRE ATT&CK coverage
# ---------------------------------------------------------------------------
# MITRE ATT&CK v20 Enterprise tactics, matrix order (attack.mitre.org/tactics/enterprise)
TACTICS = [
    ("TA0043", "Reconnaissance"), ("TA0042", "Resource Development"),
    ("TA0001", "Initial Access"), ("TA0002", "Execution"), ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"), ("TA0005", "Stealth"), ("TA0112", "Defense Impairment"),
    ("TA0006", "Credential Access"), ("TA0007", "Discovery"), ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"), ("TA0011", "Command and Control"), ("TA0010", "Exfiltration"),
    ("TA0040", "Impact"),
]


def load_rules() -> list[dict]:
    rules = []
    for f in sorted(RULES_DIR.glob("*.y*ml")):
        try:
            d = yaml.safe_load(f.read_text()) or {}
        except Exception:
            continue
        if d.get("id"):
            rules.append({"id": d["id"], "name": d.get("name", ""), "severity": d.get("severity"),
                          "type": d.get("type"), "enabled": d.get("enabled", True),
                          "mitre": d.get("mitre") or []})
    return rules


def mitre(range_name: str) -> dict:
    name, gte, _ = resolve_range(range_name)
    res = osclient.search(ALERTS, {"size": 0, "query": {"range": {"first_seen": {"gte": gte}}},
                                   "aggs": {"t": {"terms": {"field": "threat.technique.id", "size": 200}}}})
    hits = {b["key"]: b["doc_count"] for b in res.get("aggregations", {}).get("t", {}).get("buckets", [])}
    rules = load_rules()
    techniques: dict[str, dict] = {}
    for r in rules:
        for m in r["mitre"]:
            t = techniques.setdefault(m["id"], {"id": m["id"], "name": m["name"],
                                               "tactics": [], "rules": [], "alerts": hits.get(m["id"], 0)})
            if m["tactic"] not in t["tactics"]:
                t["tactics"].append(m["tactic"])
            t["rules"].append(r["id"])
    columns = []
    for tid, tname in TACTICS:
        techs = sorted((t for t in techniques.values() if tname in t["tactics"]), key=lambda t: t["id"])
        columns.append({"id": tid, "name": tname, "techniques": techs})
    return {"range": name, "rules": rules, "tactics": columns,
            "covered_tactics": sum(1 for c in columns if c["techniques"]),
            "technique_count": len(techniques)}
