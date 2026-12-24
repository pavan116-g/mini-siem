"""One-off: turn the existing alerts into tickets.

  dry run (default, writes nothing):
    docker compose run --rm --no-deps -v "$PWD/scripts:/scripts:ro" \
      --entrypoint python detector /scripts/migrate-alerts-to-tickets.py
  apply:
    ... /scripts/migrate-alerts-to-tickets.py --apply

Rules:
  - alerts are processed oldest first, so ticket IDs follow time order
  - alert already closed            -> closed ticket, resolution benign,
                                        note "migrated from a closed alert"
  - alert open, last seen > 7 days  -> closed ticket, resolution benign,
                                        note "auto-closed: stale test data"
  - alert open and recent           -> open ticket (status/assignee kept)
  - an alert whose activity an earlier migrated ticket already covers
    (same rule + same main risk object) is folded into that ticket
  - refuses to run twice: stops if any migrated ticket already exists
Runs inside the detector image, as the detector account.
"""
from __future__ import annotations

import datetime as dt
import os
import pathlib
import sys

import yaml

sys.path.insert(0, "/app")
from engine import Candidate                                       # noqa: E402
from osclient import OpenSearch                                    # noqa: E402
from tickets import TICKETS_INDEX, create_or_update_ticket, now_iso  # noqa: E402

APPLY = "--apply" in sys.argv
STALE = dt.timedelta(days=7)
RULES = {}
for f in sorted(pathlib.Path(os.environ.get("RULES_DIR", "/app/rules")).glob("*.y*ml")):
    r = yaml.safe_load(f.read_text())
    RULES[r["id"]] = r


def ts(s):
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def group_from_dedup_key(key: str) -> dict:
    # "R009|host.name=lab-vm|source.ip=192.168.122.1|user.name=labadmin"
    return dict(p.split("=", 1) for p in key.split("|")[1:] if "=" in p)


def closed_at_of(a: dict) -> str | None:
    for h in reversed(a.get("history") or []):
        if h.get("action") == "status -> closed":
            return h.get("at")
    return a.get("closed_at")


def main() -> int:
    os_ = OpenSearch(os.environ.get("OPENSEARCH_URL", "https://opensearch:9200"))
    already = os_.search(TICKETS_INDEX, {"size": 0, "query": {"match": {"activity.text": "migrated"}}})
    if already.get("hits", {}).get("total", {}).get("value", 0):
        print("Migrated tickets already exist - refusing to run twice.")
        return 1
    alerts = [dict(h["_source"], _id=h["_id"]) for h in os_.search("alerts", {
        "size": 10000, "sort": [{"first_seen": "asc"}]})["hits"]["hits"]]
    now = dt.datetime.now(dt.timezone.utc)
    plan = {"closed alert": 0, "stale (>7d)": 0, "open": 0, "skipped (unknown rule)": 0}
    print(f"{'alert':<22} {'rule':<5} {'status':<13} {'last seen':<17} -> ticket")
    for a in alerts:
        rule = RULES.get((a.get("rule") or {}).get("id"))
        if not rule:
            plan["skipped (unknown rule)"] += 1
            continue
        status = a.get("status", "new")
        if status == "closed":
            kind, note, t_status = "closed alert", "migrated from a closed alert", "closed"
        elif now - ts(a["last_seen"]) > STALE:
            kind, note, t_status = "stale (>7d)", "auto-closed: stale test data", "closed"
        else:
            kind, note, t_status = "open", None, ("in_progress" if status == "acknowledged" else "new")
        plan[kind] += 1
        line = f"{a['_id'][:20]:<22} {rule['id']:<5} {status:<13} {a['last_seen'][:16]:<17} -> {t_status}"
        if t_status == "closed":
            line += " · benign"
        if not APPLY:
            print(line)
            continue
        cand = Candidate(rule=rule, group=group_from_dedup_key(a["dedup_key"]),
                         count=a.get("event_count", 1), first_seen=a["first_seen"], last_seen=a["last_seen"])
        created = a.get("created_at") or a["first_seen"]
        tid, what = create_or_update_ticket(os_, cand, a["_id"], created_at=created)
        if what != "created":
            print(line.replace("->", "=>") + f" (folded into {tid})")
            continue
        doc = os_.get(TICKETS_INDEX, tid)
        doc["status"] = t_status
        doc["assignee"] = a.get("assignee")
        doc["activity"].append({"time": now_iso(), "who": "migration",
                                "text": f"Imported from alert {a['_id']}" + (f" ({note})" if note else "")})
        if t_status == "closed":
            closed = closed_at_of(a) if kind == "closed alert" else None
            doc["closed_at"] = closed or now_iso()
            doc["acknowledged_at"] = a.get("acknowledged_at") or doc["closed_at"]
            doc["resolution"] = "benign"
            doc["activity"].append({"time": doc["closed_at"], "who": "migration",
                                    "text": f"Closed as Benign: {note}"})
        elif a.get("acknowledged_at"):
            doc["acknowledged_at"] = a["acknowledged_at"]
        os_.put(TICKETS_INDEX, tid, doc)
        print(line + f"  [{tid}]")
    os_.refresh(TICKETS_INDEX)
    print("\nsummary:", plan, "(dry run - nothing written)" if not APPLY else "(applied)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
