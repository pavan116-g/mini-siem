"""Tickets: every alert becomes a ticket an analyst can acknowledge, work and close.

The detector calls create_or_update_ticket() for every candidate it writes as
an alert. The alerts index and the rules are unchanged; tickets are a layer on
top, stored in the OpenSearch index `minisiem-tickets`.

Grouping: one OPEN ticket per (rule, main risk object). While it is open, new
activity from the same rule and the same IP/user is appended to it (event
count, last_seen, evidence, an "+N events" activity entry). Once closed, only
activity newer than the closed ticket opens a new one, so re-evaluating the
same time window never re-opens what an analyst just closed.

Ticket IDs (TKT-0001, ...) come from a counter document updated with
optimistic locking, so two writers can never hand out the same ID.

Event counts and evidence are recomputed from logs-* with the rule's own
filter each time (not added up), so re-running a cycle is always idempotent.
"""
from __future__ import annotations

import datetime as dt
import logging
import os.path
import time

from engine import LOGS_INDEX, _term_filters

log = logging.getLogger("detector.tickets")

TICKETS_INDEX = "minisiem-tickets"
META_INDEX = "minisiem-tickets-meta"
COUNTER_ID = "ticket-counter"
OPEN = ["new", "in_progress"]

SEVERITY_BASE = {"critical": 70, "high": 50, "medium": 30, "low": 15}
PRIVILEGED_USERS = {"root"}
PRIVILEGED_GROUPS = {"sudo", "admin", "wheel", "root"}

# which candidate field is the ticket's main risk object, in priority order
MAIN_OBJECT_FIELDS = [("source.ip", "ip"), ("user.name", "user"), ("host.name", "device")]


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _human_duration(seconds: float) -> str:
    s = int(round(seconds))
    if s < 2:
        return "1 second"
    if s < 120:
        return f"{s} seconds"
    if s < 7200:
        return f"{s // 60} minutes"
    return f"{s // 3600} hours"


# ---------------------------------------------------------------------------
# ticket IDs
# ---------------------------------------------------------------------------
def next_ticket_id(os) -> str:
    for _ in range(20):
        r = os.session.get(f"{os.url}/{META_INDEX}/_doc/{COUNTER_ID}", timeout=os.timeout)
        if r.status_code == 404:
            ok = os.session.put(f"{os.url}/{META_INDEX}/_create/{COUNTER_ID}",
                                params={"refresh": "true"}, json={"value": 1}, timeout=os.timeout)
            if ok.status_code in (200, 201):
                return "TKT-0001"
            continue  # someone else created it first: retry
        r.raise_for_status()
        doc = r.json()
        value = doc["_source"]["value"] + 1
        if os.put(META_INDEX, COUNTER_ID, {"value": value}, doc["_seq_no"], doc["_primary_term"]):
            return f"TKT-{value:04d}"
        time.sleep(0.05)
    raise RuntimeError("could not allocate a ticket id")


# ---------------------------------------------------------------------------
# evidence: the rule's matching raw log lines
# ---------------------------------------------------------------------------
def _evidence_query(rule: dict, group: dict, start: str, end: str) -> dict:
    """Events this rule matched for this entity between start and end."""
    if rule["type"] == "sequence":
        branches = [{"bool": {"filter": _term_filters(rule[p]["filter"])}} for p in ("first", "then")]
        match = [{"bool": {"should": branches, "minimum_should_match": 1}}]
    else:
        match = _term_filters(rule.get("filter"))
    terms = [{"term": {f: v}} for f, v in group.items()]
    rng = {"range": {"@timestamp": {"gte": start, "lte": end}}}
    return {"bool": {"filter": [rng] + match + terms}}


def collect_evidence(os, rule: dict, group: dict, start: str, end: str) -> dict:
    q = _evidence_query(rule, group, start, end)
    fields = ["@timestamp", "message", "event.outcome", "event.action", "event.source",
              "user.name", "source.ip", "host.name", "url.path", "process.command_line",
              "group.name", "destination.port", "log.file.path"]
    first = os.search(LOGS_INDEX, {"size": 3, "sort": [{"@timestamp": "asc"}], "_source": fields,
                                   "query": q, "track_total_hits": True})
    total = first.get("hits", {}).get("total", {}).get("value", 0)
    head = [h["_source"] for h in first.get("hits", {}).get("hits", [])]
    tail = []
    if total > 3:
        last = os.search(LOGS_INDEX, {"size": 1, "sort": [{"@timestamp": "desc"}], "_source": fields, "query": q})
        tail = [h["_source"] for h in last.get("hits", {}).get("hits", [])]
    # a few aggregates the summary and risk objects need
    aggs = os.search(LOGS_INDEX, {"size": 0, "query": q, "aggs": {
        "users": {"terms": {"field": "user.name", "size": 5}},
        "urls": {"terms": {"field": "url.path", "size": 3}},
        "ports": {"cardinality": {"field": "destination.port"}},
        "fails": {"filter": {"term": {"event.outcome": "failure"}}},
        "first": {"min": {"field": "@timestamp"}},
        "last": {"max": {"field": "@timestamp"}},
    }}).get("aggregations", {})
    return {
        "total": total,
        "head": head,
        "tail": tail,
        "users": [b["key"] for b in aggs.get("users", {}).get("buckets", [])],
        "urls": [b["key"] for b in aggs.get("urls", {}).get("buckets", [])],
        "ports": int(aggs.get("ports", {}).get("value") or 0),
        "fails": aggs.get("fails", {}).get("doc_count", 0),
        "first": aggs.get("first", {}).get("value_as_string"),
        "last": aggs.get("last", {}).get("value_as_string"),
    }


def _evidence_lines(ev: dict) -> dict:
    def line(e):
        return {"ts": e.get("@timestamp"), "line": e.get("message", ""),
                "outcome": e.get("event.outcome"), "action": e.get("event.action")}
    lines = [line(e) for e in ev["head"]] + [line(e) for e in ev["tail"]]
    return {"lines": lines, "more": max(0, ev["total"] - len(lines))}


# ---------------------------------------------------------------------------
# summary, risk objects, risk score
# ---------------------------------------------------------------------------
def build_summary(rule: dict, group: dict, ev: dict) -> str:
    rid = rule["id"]
    n = ev["total"] or 1
    ip = group.get("source.ip", "an unknown address")
    host = group.get("host.name") or (ev["head"][0].get("host.name") if ev["head"] else "the host")
    users = ev["users"]
    user = group.get("user.name") or (users[0] if len(users) == 1 else None)
    span = (_ts(ev["last"]) - _ts(ev["first"])).total_seconds() if ev["first"] and ev["last"] else 0
    dur = _human_duration(span)
    for_user = f" for {user}" if user else (f" for {len(users)} accounts" if len(users) > 1 else "")
    if rid == "R001":
        return f"{n} failed SSH logins{for_user} from {ip} in {dur}."
    if rid == "R002":
        return (f"{ev['fails']} failed SSH logins{for_user} from {ip} in {dur}, "
                f"then a successful login from the same address.")
    if rid == "R003":
        return f"{ev['ports'] or n} blocked ports probed from {ip} on {host} in {dur}."
    if rid == "R004":
        return f"New local account {user or 'unknown'} created on {host}."
    if rid == "R005":
        return f"{user or 'A user'} was added to the {group.get('group.name', 'privileged')} group on {host}."
    if rid == "R006":
        return f"Successful SSH login as root from {ip} on {host}."
    if rid == "R007":
        return f"{user or 'A user'} logged in from {ip} on {host} outside business hours."
    if rid == "R008":
        paths = ", ".join(ev["urls"][:3]) or "sensitive paths"
        return f"{n} requests for sensitive paths ({paths}) from {ip} to {host}."
    if rid == "R009":
        cmd = next((e.get("process.command_line") for e in ev["head"] if e.get("process.command_line")), "")
        return f"{user or 'A user'} ran a download-and-execute command on {host}: {cmd}".rstrip(": ") + "."
    if rid == "R010":
        return f"{n} events on {host} from {ip}, which is on a threat-intel blocklist."
    return f"{rule['name']}: {n} events."


def build_risk_objects(rule: dict, group: dict, ev: dict) -> list[dict]:
    objs = []
    def add(t, v):
        if v and {"type": t, "value": v} not in objs:
            objs.append({"type": t, "value": v})
    add("ip", group.get("source.ip"))
    add("device", group.get("host.name") or (ev["head"][0].get("host.name") if ev["head"] else None))
    add("user", group.get("user.name"))
    for u in ev["users"][:3]:          # accounts targeted (up to 3)
        add("user", u)
    for u in ev["urls"][:3]:
        add("url", u)
    for e in ev["head"]:
        add("process", e.get("process.command_line"))
    return objs


def main_object(group: dict) -> tuple[str, str]:
    for field, otype in MAIN_OBJECT_FIELDS:
        if group.get(field):
            return otype, str(group[field])
    return "rule", "-"


def risk_score(os, ticket: dict) -> tuple[int, str]:
    sev = ticket["severity"]
    score = SEVERITY_BASE.get(sev, 15)
    why = [f"{sev} rule"]
    ip = next((o["value"] for o in ticket["risk_objects"] if o["type"] == "ip"), None)
    if ip:
        others = os.search(TICKETS_INDEX, {"size": 0, "query": {"bool": {
            "filter": [{"terms": {"status": OPEN}}, {"term": {"risk_objects.value": ip}}],
            "must_not": [{"term": {"id": ticket["id"]}}]}}}).get("hits", {}).get("total", {}).get("value", 0)
        if others:
            score += min(25, 5 * others)
            why.append(f"attacker IP in {others} open ticket{'s' if others != 1 else ''}")
    users = {o["value"] for o in ticket["risk_objects"] if o["type"] == "user"}
    if users & PRIVILEGED_USERS or ticket.get("privileged_group"):
        score += 15
        why.append("root account" if users & PRIVILEGED_USERS else f"{ticket['privileged_group']} group")
    return min(score, 100), " × ".join(why)


def data_source(ev: dict) -> str:
    e = ev["head"][0] if ev["head"] else {}
    src = e.get("event.source") or "logs"
    path = os.path.basename(e.get("log.file.path") or "")
    host = e.get("host.name")
    return " · ".join(x for x in (src, path, host) if x)


# ---------------------------------------------------------------------------
# create or update
# ---------------------------------------------------------------------------
def _latest_for_key(os, key: str) -> dict | None:
    res = os.search(TICKETS_INDEX, {"size": 1, "sort": [{"created_at": "desc"}],
                                    "seq_no_primary_term": True,
                                    "query": {"term": {"group_key": key}}})
    hits = res.get("hits", {}).get("hits", [])
    return hits[0] if hits else None


def _fill(os, ticket: dict, rule: dict, group: dict, ev: dict) -> None:
    ticket["summary"] = build_summary(rule, group, ev)
    ticket["risk_objects"] = build_risk_objects(rule, group, ev)
    ticket["evidence"] = _evidence_lines(ev)
    ticket["event_count"] = ev["total"]
    ticket["data_source"] = data_source(ev) or ticket.get("data_source")
    if ev["first"]:
        ticket["first_seen"] = min(ticket.get("first_seen") or ev["first"], ev["first"])
    if ev["last"]:
        ticket["last_seen"] = max(ticket.get("last_seen") or ev["last"], ev["last"])
    if group.get("group.name") in PRIVILEGED_GROUPS:
        ticket["privileged_group"] = group["group.name"]
    ticket["risk_score"], ticket["risk_reason"] = risk_score(os, ticket)


def create_or_update_ticket(os, cand, alert_id: str | None = None, *, status: str | None = None,
                            created_at: str | None = None, extra_activity: list | None = None) -> tuple[str, str]:
    """Open a ticket for this candidate, or append to the open one.

    Returns (ticket_id, what) where what is "created", "updated" or "unchanged".
    status/created_at/extra_activity are only used by the one-off migration.
    """
    rule, group = cand.rule, cand.group
    otype, ovalue = main_object(group)
    key = f"{rule['id']}|{otype}:{ovalue}"
    hit = _latest_for_key(os, key)

    if hit and hit["_source"]["status"] in OPEN:
        t = hit["_source"]
        ev = collect_evidence(os, rule, group, t["first_seen"], max(t["last_seen"], cand.last_seen))
        before = (t.get("event_count", 0), t.get("last_seen"))
        _fill(os, t, rule, group, ev)
        if alert_id and alert_id not in t.setdefault("alert_ids", []):
            t["alert_ids"].append(alert_id)
        added = t["event_count"] - before[0]
        if (t["event_count"], t["last_seen"]) == before:
            return t["id"], "unchanged"
        if added > 0:
            t["activity"].append({"time": now_iso(), "who": "detector",
                                  "text": f"+{added} event{'s' if added != 1 else ''}"})
        t["updated_at"] = now_iso()
        if not os.put(TICKETS_INDEX, t["id"], t, hit["_seq_no"], hit["_primary_term"]):
            log.info("ticket %s changed meanwhile; will update next cycle", t["id"])
            return t["id"], "unchanged"
        return t["id"], "updated"

    if hit and _ts(cand.last_seen) <= _ts(hit["_source"]["last_seen"]):
        # closed ticket already covers this activity (same window re-evaluated)
        return hit["_source"]["id"], "unchanged"

    start = cand.first_seen
    if hit:  # a closed ticket exists: only count what came after it
        start = max(cand.first_seen, hit["_source"]["last_seen"])
    ev = collect_evidence(os, rule, group, start, cand.last_seen)
    tid = next_ticket_id(os)
    created = created_at or now_iso()
    t = {
        "id": tid,
        "group_key": key,
        "status": status or "new",
        "severity": rule["severity"],
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "rule_logic": rule.get("logic") or rule.get("description", ""),
        "mitre": [{"id": m["id"], "name": m["name"], "tactic": m.get("tactic")} for m in rule.get("mitre") or []],
        "mitre_ids": [m["id"] for m in rule.get("mitre") or []],
        "host": group.get("host.name"),
        "first_seen": ev["first"] or cand.first_seen,
        "last_seen": ev["last"] or cand.last_seen,
        "created_at": created,
        "updated_at": now_iso(),
        "assignee": None,
        "acknowledged_at": None,
        "closed_at": None,
        "resolution": None,
        "alert_ids": [alert_id] if alert_id else [],
        "activity": [{"time": created, "who": "detector", "text": f"Ticket created by rule {rule['id']}"}],
    }
    _fill(os, t, rule, group, ev)
    t["activity"] += extra_activity or []
    os.put(TICKETS_INDEX, tid, t)
    os.refresh(TICKETS_INDEX)
    return tid, "created"
