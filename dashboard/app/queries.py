"""OpenSearch query builders for the dashboard.

Kept separate from the HTTP layer (main.py) so the queries are easy to read and
test. All event queries hit `logs-*`; alert queries hit `alerts`.
"""
from __future__ import annotations

from . import osclient

LOGS = "logs-*"
ALERTS = "alerts"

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


def set_alert_status(alert_id: str, status: str) -> bool:
    doc = osclient.get(ALERTS, alert_id)
    if not doc or not doc.get("found"):
        return False
    osclient.update(ALERTS, alert_id, {"status": status})
    return True
