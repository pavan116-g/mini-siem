"""Incident correlation: group related alerts into multi-stage incidents.

Every cycle, after rules run:

  1. Load alerts seen in the last LOOKBACK (24 h).
  2. Link two alerts when they share an entity (same source IP or same user,
     or the same host when one of them has no source IP, e.g. a new account)
     AND happened within GAP (1 h) of each other. Linked alerts form a group
     (union-find), so A-B-C chains join even if A and C share nothing directly.
  3. A group with alerts from 2+ different rules is an incident: e.g.
     port scan -> SSH brute force -> root login -> new user, all from one IP.
  4. Upsert it into the `incidents` index. An incident that already holds any
     of the group's alerts is reused (and its alert list merged), so the same
     attack never shows up twice; if two incidents turn out to be one attack,
     the newer is merged into the older and closed with `merged_into`. Analyst fields (status, assignee, notes) are
     preserved; a CLOSED incident that gains new alerts is reopened as `new`.

Tactics are listed in the order they happened (the kill chain). Severity is the
highest alert severity, raised to critical when the attack spans 3+ ATT&CK
tactics (a real kill chain, not just noise).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging

log = logging.getLogger("detector.correlate")

ALERTS_INDEX = "alerts"
INCIDENTS_INDEX = "incidents"
LOOKBACK = "now-24h"
GAP = dt.timedelta(hours=1)

SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
# Enterprise ATT&CK tactic order: incidents list tactics in kill-chain order.
TACTIC_ORDER = [
    "Reconnaissance", "Resource Development", "Initial Access", "Execution",
    "Persistence", "Privilege Escalation", "Stealth", "Defense Impairment", "Credential Access",
    "Discovery", "Lateral Movement", "Collection", "Command and Control",
    "Exfiltration", "Impact",
]


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


def _entities(a: dict) -> set[str]:
    """Strong identity keys: the same source IP or the same user."""
    keys = set()
    if (a.get("source") or {}).get("ip"):
        keys.add("ip:" + a["source"]["ip"])
    if (a.get("user") or {}).get("name"):
        keys.add("user:" + a["user"]["name"])
    return keys


def _host(a: dict) -> str | None:
    return (a.get("host") or {}).get("name")


def _linked(a: dict, b: dict, ea: set, eb: set) -> bool:
    """Same IP or user; or, when either alert has no source IP (e.g. a new
    account appeared), the same host. Asset-based linking ties local actions
    like account creation to the remote attacker active on that machine."""
    if ea & eb:
        return True
    no_ip = not (a.get("source") or {}).get("ip") or not (b.get("source") or {}).get("ip")
    return no_ip and _host(a) is not None and _host(a) == _host(b)


def _close_in_time(a: dict, b: dict) -> bool:
    """True if the two alerts' [first_seen, last_seen] spans are within GAP."""
    a0, a1 = _ts(a["first_seen"]), _ts(a["last_seen"])
    b0, b1 = _ts(b["first_seen"]), _ts(b["last_seen"])
    gap = max(b0 - a1, a0 - b1, dt.timedelta(0))
    return gap <= GAP


def group_alerts(alerts: list[dict]) -> list[list[dict]]:
    """Union-find over alerts linked by shared entity + time proximity."""
    parent = list(range(len(alerts)))

    def find(i):
        while parent[i] != i:
            parent[i] = parent[parent[i]]
            i = parent[i]
        return i

    ents = [_entities(a) for a in alerts]
    for i in range(len(alerts)):
        for j in range(i + 1, len(alerts)):
            if _linked(alerts[i], alerts[j], ents[i], ents[j]) and _close_in_time(alerts[i], alerts[j]):
                parent[find(i)] = find(j)

    groups: dict[int, list[dict]] = {}
    for i, a in enumerate(alerts):
        groups.setdefault(find(i), []).append(a)
    return list(groups.values())


def _ordered_tactics(names) -> list[str]:
    """Dedupe, keeping first-seen order (callers pass tactics chronologically)."""
    return list(dict.fromkeys(names))


def summarize(group: list[dict]) -> dict:
    group = sorted(group, key=lambda a: a["first_seen"])   # tactics in the order they happened
    tactics, techniques = [], []
    ips, users, hosts, countries, intel = set(), set(), set(), set(), set()
    sev = "low"
    for a in group:
        th = a.get("threat") or {}
        tactics += (th.get("tactic") or {}).get("name") or []
        techniques += (th.get("technique") or {}).get("id") or []
        intel.update((th.get("intel") or {}).get("source") or [])
        if (a.get("source") or {}).get("ip"):
            ips.add(a["source"]["ip"])
            cn = ((a["source"].get("geo") or {}).get("country_name"))
            if cn:
                countries.add(cn)
        if (a.get("user") or {}).get("name"):
            users.add(a["user"]["name"])
        if (a.get("host") or {}).get("name"):
            hosts.add(a["host"]["name"])
        if SEV_RANK.get(a.get("severity"), 0) > SEV_RANK[sev]:
            sev = a["severity"]
    tactics = _ordered_tactics(tactics)
    if len(tactics) >= 3:
        sev = "critical"
    who = (f"from {', '.join(sorted(ips))}" if ips
           else f"by {', '.join(sorted(users))}" if users else "")
    where = f" on {', '.join(sorted(hosts))}" if hosts else ""
    return {
        "title": f"Multi-stage activity {who}{where}".strip(),
        "severity": sev,
        "alert_ids": [a["_id"] for a in group],
        "rule_ids": sorted({(a.get("rule") or {}).get("id") for a in group} - {None}),
        "tactics": tactics,
        "techniques": sorted(set(techniques)),
        "entities": {"ips": sorted(ips), "users": sorted(users), "hosts": sorted(hosts),
                     "countries": sorted(countries)},
        "intel_sources": sorted(intel),
        "first_seen": group[0]["first_seen"],
        "last_seen": max(a["last_seen"] for a in group),
    }


def _merge(primary: dict, s: dict) -> dict:
    """Fold a fresh group summary `s` into an existing incident document."""
    doc = dict(primary)
    old_ids = primary.get("alert_ids", [])
    doc.update(s)
    doc["alert_ids"] = list(dict.fromkeys(old_ids + s["alert_ids"]))
    doc["alert_count"] = len(doc["alert_ids"])
    doc["rule_ids"] = sorted(set(primary.get("rule_ids", [])) | set(s["rule_ids"]))
    # older tactics (alerts that aged out of the lookback) stay in front
    doc["tactics"] = _ordered_tactics(
        [t for t in primary.get("tactics", []) if t not in s["tactics"]] + s["tactics"])
    doc["techniques"] = sorted(set(primary.get("techniques", [])) | set(s["techniques"]))
    doc["intel_sources"] = sorted(set(primary.get("intel_sources", [])) | set(s["intel_sources"]))
    doc["first_seen"] = min(primary.get("first_seen", s["first_seen"]), s["first_seen"])
    for k in ("status", "assignee", "notes", "history", "created_at", "acknowledged_at", "closed_at"):
        if k in primary:
            doc[k] = primary[k]
    if SEV_RANK.get(primary.get("severity"), 0) > SEV_RANK[s["severity"]]:
        doc["severity"] = primary["severity"]
    if len(doc["tactics"]) >= 3:
        doc["severity"] = "critical"
    return doc


def correlate(os) -> int:
    """Build/refresh incidents. Returns how many new incidents were created."""
    os.refresh(ALERTS_INDEX)   # alerts written moments ago must be searchable now
    res = os.search(ALERTS_INDEX, {
        "size": 1000,
        "sort": [{"first_seen": "asc"}],
        "query": {"range": {"last_seen": {"gte": LOOKBACK}}},
    })
    alerts = [dict(h["_source"], _id=h["_id"]) for h in res.get("hits", {}).get("hits", [])
              if h["_source"].get("first_seen") and h["_source"].get("last_seen")]

    created = 0
    for group in group_alerts(alerts):
        if len({(a.get("rule") or {}).get("id") for a in group}) < 2:
            continue
        s = summarize(group)

        # incidents already holding any of these alerts (oldest first)
        found = os.search(INCIDENTS_INDEX, {
            "size": 20, "sort": [{"created_at": "asc"}], "seq_no_primary_term": True,
            "query": {"bool": {"filter": [{"terms": {"alert_ids": s["alert_ids"]}}],
                               "must_not": [{"exists": {"field": "merged_into"}}]}},
        }).get("hits", {}).get("hits", [])

        if not found:
            inc_id = hashlib.sha1(("incident|" + s["alert_ids"][0]).encode()).hexdigest()[:20]
            now = _now_iso()
            doc = dict(s, status="new", created_at=now, alert_count=len(s["alert_ids"]),
                       history=[{"at": now, "by": "detector", "action": "created"}])
            doc["@timestamp"] = s["first_seen"]
            os.put(INCIDENTS_INDEX, inc_id, doc)
            created += 1
            log.warning("INCIDENT %s: %s [%s] (%d alerts, %s)", inc_id, s["title"],
                        " -> ".join(s["tactics"]), len(s["alert_ids"]), s["severity"])
            continue

        # The oldest matching incident absorbs the group; any others turned out
        # to be the same attack and are merged into it.
        primary_hit, dupes = found[0], found[1:]
        inc_id, old = primary_hit["_id"], primary_hit["_source"]
        doc = old
        for d in dupes:
            src = d["_source"]
            doc = dict(doc)
            doc["alert_ids"] = list(dict.fromkeys(doc.get("alert_ids", []) + src.get("alert_ids", [])))
            doc["notes"] = doc.get("notes", []) + [dict(n, text=f"[from merged incident {d['_id']}] {n['text']}")
                                                   for n in src.get("notes", [])]
        doc = _merge(doc, s)
        grew = doc["alert_count"] > len(old.get("alert_ids", []))
        if not grew and not dupes and doc == old:
            continue
        if grew and old.get("status") == "closed":
            doc["status"] = "new"
            doc.setdefault("history", []).append(
                {"at": _now_iso(), "by": "detector", "action": "reopened: new alerts joined"})
        for d in dupes:
            doc.setdefault("history", []).append(
                {"at": _now_iso(), "by": "detector", "action": f"merged incident {d['_id']} into this one"})
        # only write if no analyst edited it since we read it (else retry next cycle)
        if not os.put(INCIDENTS_INDEX, inc_id, doc, primary_hit["_seq_no"], primary_hit["_primary_term"]):
            log.info("incident %s changed meanwhile; will merge next cycle", inc_id)
            continue
        for d in dupes:
            dup = dict(d["_source"], status="closed", merged_into=inc_id, closed_at=_now_iso())
            dup.setdefault("history", []).append(
                {"at": _now_iso(), "by": "detector", "action": f"merged into incident {inc_id}"})
            os.put(INCIDENTS_INDEX, d["_id"], dup, d["_seq_no"], d["_primary_term"])
            log.warning("incident %s merged into %s", d["_id"], inc_id)
        if grew:
            log.warning("incident %s grew to %d alerts (%s)", inc_id, doc["alert_count"],
                        " -> ".join(doc["tactics"]))
    return created
