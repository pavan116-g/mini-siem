"""Rule evaluation and alert writing.

Three engines, chosen per rule by its `type`:

  threshold  count (or distinct-value cardinality) per group over a window
             -> R001 (SSH brute force), R003 (port scan)
  sequence   a first pattern reaching a threshold, then a second pattern from
             the same group within the window
             -> R002 (brute force then success)
  match      any event matching a filter, grouped into one alert per entity,
             with optional off-hours restriction
             -> R004 (new user), R005 (sudo group add), R006 (root SSH login),
                R007 (off-hours login), R008 (suspicious URL), R009 (ClickFix),
                R010 (known-bad IP, via the threat-intel blocklist)

Every engine yields `Candidate`s. A candidate becomes (or refreshes) one alert,
deduplicated by rule + group within the rule's dedup period. Alerts carry the
rule's MITRE ATT&CK mapping plus GeoIP / threat-intel enrichment of source.ip.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import logging
from dataclasses import dataclass, field
from zoneinfo import ZoneInfo

from intel import INTEL

log = logging.getLogger("detector.engine")

LOGS_INDEX = "logs-*"
ALERTS_INDEX = "alerts"

# Which log field maps to which alert identity field.
_IDENTITY = {
    "source.ip": "src",
    "user.name": "user",
    "host.name": "host",
    "group.name": "group",
}


# ---------------------------------------------------------------------------
# helpers
# ---------------------------------------------------------------------------
def parse_duration(text: str) -> int:
    """'2m' -> 120, '1h' -> 3600, '30s' -> 30, '1d' -> 86400."""
    text = str(text).strip()
    units = {"s": 1, "m": 60, "h": 3600, "d": 86400}
    if text[-1] in units:
        return int(float(text[:-1]) * units[text[-1]])
    return int(text)  # bare number = seconds


def _since(seconds: int) -> dict:
    """A range filter: @timestamp >= now - seconds."""
    return {"range": {"@timestamp": {"gte": f"now-{seconds}s", "lte": "now"}}}


def _term_filters(filt: dict) -> list:
    """Turn a YAML `filter:` map into OpenSearch query clauses.

    Value forms per field:
      scalar                      -> term (exact match)
      list                        -> terms (field in list)
      {wildcard: "*p*"}           -> wildcard (case-insensitive)
      {regexp: "..."}             -> regexp  (case-insensitive)
      {any_wildcard: ["*a*", ...]} -> OR of wildcards on that field
      {any_regexp:  ["...", ...]}  -> OR of regexps on that field
      {intel: blocklist}          -> field (an ip) is in the threat-intel blocklist
    Patterns let R008/R009 match suspicious URLs and commands; `intel` drives R010.
    """
    out = []
    for field_name, value in (filt or {}).items():
        if isinstance(value, dict):
            out.append(_pattern_clause(field_name, value))
        elif isinstance(value, list):
            out.append({"terms": {field_name: value}})
        else:
            out.append({"term": {field_name: value}})
    return out


def _pattern_clause(field_name: str, spec: dict) -> dict:
    ci = {"case_insensitive": True}
    if "intel" in spec:
        cidrs = INTEL.cidrs()
        if not cidrs:  # nothing loaded: match nothing rather than everything
            return {"bool": {"must_not": {"match_all": {}}}}
        return {"terms": {field_name: cidrs}}
    if "wildcard" in spec:
        return {"wildcard": {field_name: {"value": spec["wildcard"], **ci}}}
    if "regexp" in spec:
        return {"regexp": {field_name: {"value": spec["regexp"], **ci}}}
    if "any_wildcard" in spec:
        shoulds = [{"wildcard": {field_name: {"value": p, **ci}}} for p in spec["any_wildcard"]]
        return {"bool": {"should": shoulds, "minimum_should_match": 1}}
    if "any_regexp" in spec:
        shoulds = [{"regexp": {field_name: {"value": p, **ci}}} for p in spec["any_regexp"]]
        return {"bool": {"should": shoulds, "minimum_should_match": 1}}
    raise ValueError(f"unsupported pattern spec for {field_name}: {spec}")


def _as_list(value) -> list:
    return value if isinstance(value, list) else [value]


@dataclass
class Candidate:
    rule: dict
    group: dict                      # {field_path: value}, e.g. {"source.ip": "1.2.3.4"}
    count: int
    first_seen: str                  # ISO8601
    last_seen: str
    extra: dict = field(default_factory=dict)   # for the description, e.g. {"ports": 25}

    def dedup_key(self) -> str:
        parts = [f"{k}={v}" for k, v in sorted(self.group.items())]
        return self.rule["id"] + "|" + "|".join(parts)

    def identity(self) -> dict:
        """Map group fields onto alert identity fields (src/user/host/group)."""
        out = {}
        for fpath, value in self.group.items():
            key = _IDENTITY.get(fpath)
            if key:
                out[key] = value
        return out

    def describe(self) -> str:
        r = self.rule
        ident = self.identity()
        bits = []
        if "ports" in self.extra:
            bits.append(f"{self.extra['ports']} ports")
        else:
            bits.append(f"{self.count} event{'s' if self.count != 1 else ''}")
        if ident.get("src"):
            bits.append(f"from {ident['src']}")
        if ident.get("user"):
            bits.append(f"user {ident['user']}")
        if ident.get("group"):
            bits.append(f"group {ident['group']}")
        if ident.get("host"):
            bits.append(f"on {ident['host']}")
        return f"{r['name']}: " + ", ".join(bits)


# ---------------------------------------------------------------------------
# engines
# ---------------------------------------------------------------------------
def run_threshold(rule: dict, os) -> list[Candidate]:
    window = parse_duration(rule["window"])
    group_by = rule["group_by"]
    use_card = rule.get("count") == "cardinality"

    sub_aggs = {
        "first": {"min": {"field": "@timestamp"}},
        "last": {"max": {"field": "@timestamp"}},
    }
    if use_card:
        sub_aggs["card"] = {"cardinality": {"field": rule["cardinality_field"]}}

    body = {
        "size": 0,
        "query": {"bool": {"filter": [_since(window)] + _term_filters(rule.get("filter"))}},
        "aggs": {"g": {"terms": {"field": group_by, "size": 1000}, "aggs": sub_aggs}},
    }
    res = os.search(LOGS_INDEX, body)
    out = []
    for b in res.get("aggregations", {}).get("g", {}).get("buckets", []):
        count = int(b["card"]["value"]) if use_card else b["doc_count"]
        if count < rule["threshold"]:
            continue
        extra = {"ports": count} if use_card else {}
        out.append(Candidate(
            rule=rule, group={group_by: b["key"]}, count=count,
            first_seen=b["first"]["value_as_string"],
            last_seen=b["last"]["value_as_string"], extra=extra,
        ))
    return out


def run_sequence(rule: dict, os) -> list[Candidate]:
    window = parse_duration(rule["window"])
    group_by = rule["group_by"]

    def agg(filt):
        body = {
            "size": 0,
            "query": {"bool": {"filter": [_since(window)] + _term_filters(filt)}},
            "aggs": {"g": {"terms": {"field": group_by, "size": 1000}, "aggs": {
                "first": {"min": {"field": "@timestamp"}},
                "last": {"max": {"field": "@timestamp"}},
            }}},
        }
        res = os.search(LOGS_INDEX, body)
        return {b["key"]: b for b in res.get("aggregations", {}).get("g", {}).get("buckets", [])}

    firsts = agg(rule["first"]["filter"])
    thens = agg(rule["then"]["filter"])
    threshold = rule["first"]["threshold"]

    out = []
    for key, fb in firsts.items():
        if fb["doc_count"] < threshold:
            continue
        tb = thens.get(key)
        if not tb:
            continue
        # the success must come at or after the brute-force started
        if tb["last"]["value_as_string"] < fb["first"]["value_as_string"]:
            continue
        out.append(Candidate(
            rule=rule, group={group_by: key}, count=fb["doc_count"],
            first_seen=fb["first"]["value_as_string"],
            last_seen=tb["last"]["value_as_string"],
        ))
    return out


def run_match(rule: dict, os) -> list[Candidate]:
    window = parse_duration(rule.get("window", "5m"))
    group_by = _as_list(rule["group_by"])
    off = rule.get("off_hours")

    source_fields = list(dict.fromkeys(group_by + ["@timestamp"]))
    body = {
        "size": rule.get("max_hits", 500),
        "sort": [{"@timestamp": "asc"}],
        "_source": source_fields,
        "query": {"bool": {"filter": [_since(window)] + _term_filters(rule.get("filter"))}},
    }
    res = os.search(LOGS_INDEX, body)

    tz = ZoneInfo(off["tz"]) if off else None
    start = _hhmm(off["start"]) if off else None
    end = _hhmm(off["end"]) if off else None

    groups: dict[tuple, dict] = {}
    for hit in res.get("hits", {}).get("hits", []):
        src = hit["_source"]
        ts = src.get("@timestamp")
        if off and not _is_off_hours(ts, tz, start, end):
            continue
        key = tuple(src.get(f) for f in group_by)
        g = groups.setdefault(key, {"count": 0, "first": ts, "last": ts})
        g["count"] += 1
        g["first"] = min(g["first"], ts)
        g["last"] = max(g["last"], ts)

    out = []
    for key, g in groups.items():
        group = {f: v for f, v in zip(group_by, key) if v is not None}
        out.append(Candidate(
            rule=rule, group=group, count=g["count"],
            first_seen=g["first"], last_seen=g["last"],
        ))
    return out


def _hhmm(text: str) -> int:
    h, m = str(text).split(":")
    return int(h) * 60 + int(m)


def _is_off_hours(ts_iso: str, tz, start_min: int, end_min: int) -> bool:
    """True if the local time of `ts_iso` is outside [start, end)."""
    t = dt.datetime.fromisoformat(ts_iso.replace("Z", "+00:00")).astimezone(tz)
    minutes = t.hour * 60 + t.minute
    if start_min <= end_min:
        return not (start_min <= minutes < end_min)
    # window wraps midnight (e.g. 22:00-06:00): "business" is the wrapped span
    return not (minutes >= start_min or minutes < end_min)


ENGINES = {
    "threshold": run_threshold,
    "sequence": run_sequence,
    "match": run_match,
}


# ---------------------------------------------------------------------------
# alert writing (scripted upsert: dedup + preserve status/first_seen)
# ---------------------------------------------------------------------------
_UPSERT_SCRIPT = """
def p = params;
if (ctx._source.first_seen == null) {
  ctx._source.first_seen = p.first_seen;
  ctx._source['@timestamp'] = p.first_seen;
  ctx._source.status = 'new';
  ctx._source.created_at = p.now;
  ctx._source.history = [['at': p.now, 'by': 'detector', 'action': 'created']];
  if (p.previous_alert != null) ctx._source.previous_alert = p.previous_alert;
}
ctx._source.last_seen = p.last_seen;
ctx._source.event_count = p.event_count;
ctx._source.severity = p.severity;
ctx._source.description = p.description;
ctx._source.dedup_key = p.dedup_key;
ctx._source.rule = ['id': p.rule_id, 'name': p.rule_name];
if (p.host != null)  ctx._source.host = ['name': p.host];
if (p.src != null) {
  ctx._source.source = ['ip': p.src];
  if (p.geo != null) ctx._source.source.geo = p.geo;
}
ctx._source.threat = p.threat;
if (p.user != null)  ctx._source.user = ['name': p.user];
if (p.group != null) ctx._source.group = ['name': p.group];
"""


def _alert_id(dedup_key: str, bucket: int, gen: int) -> str:
    # gen 0 keeps the original id scheme so existing alerts still dedup.
    seed = f"{dedup_key}|{bucket}" if gen == 0 else f"{dedup_key}|{bucket}|{gen}"
    return hashlib.sha1(seed.encode()).hexdigest()[:20]


def _parse_ts(ts: str) -> dt.datetime:
    return dt.datetime.fromisoformat(ts.replace("Z", "+00:00"))


def _pick_alert_id(os, dedup_key: str, bucket: int, last_seen: str) -> tuple[str, str | None]:
    """Choose which alert doc this candidate belongs to.

    Normally that's the one alert for this dedup key + period. But if the analyst
    has already CLOSED it and the attacker is active again (events newer than the
    closed alert's last_seen), start a fresh alert so it pops up as `new` instead
    of being silently folded into the closed one. Returns (alert_id, previous_id).
    """
    gen, latest_id, latest = 0, None, None
    while True:
        aid = _alert_id(dedup_key, bucket, gen)
        doc = os.get(ALERTS_INDEX, aid)
        if doc is None:
            break
        latest_id, latest = aid, doc
        gen += 1
    if latest is None:
        return _alert_id(dedup_key, bucket, 0), None
    if (latest.get("status") == "closed" and latest.get("last_seen")
            and _parse_ts(last_seen) > _parse_ts(latest["last_seen"])):
        return _alert_id(dedup_key, bucket, gen), latest_id
    return latest_id, None


def write_alert(os, cand: Candidate, now_epoch: float) -> tuple[str, bool]:
    """Upsert one alert. Returns (alert_id, created?)."""
    rule = cand.rule
    dedup_seconds = parse_duration(rule.get("dedup", "10m"))
    bucket = int(now_epoch // dedup_seconds)
    dedup_key = cand.dedup_key()
    alert_id, previous_alert = _pick_alert_id(os, dedup_key, bucket, cand.last_seen)

    ident = cand.identity()
    enr = INTEL.enrich_ip(ident.get("src"))
    mitre = rule.get("mitre") or []
    threat = {
        "technique": {"id": [m["id"] for m in mitre], "name": [m["name"] for m in mitre]},
        "tactic": {"name": list(dict.fromkeys(m["tactic"] for m in mitre))},
        "intel": {"matched": bool(enr["intel"]), "source": enr["intel"]},
    }
    params = {
        "rule_id": rule["id"],
        "rule_name": rule["name"],
        "severity": rule["severity"],
        "description": cand.describe(),
        "dedup_key": dedup_key,
        "event_count": cand.count,
        "first_seen": cand.first_seen,
        "last_seen": cand.last_seen,
        "host": ident.get("host"),
        "src": ident.get("src"),
        "user": ident.get("user"),
        "group": ident.get("group"),
        "previous_alert": previous_alert,
        "geo": enr["geo"],
        "threat": threat,
        "now": dt.datetime.now(dt.timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z"),
    }
    body = {
        "scripted_upsert": True,
        "upsert": {},
        "script": {"lang": "painless", "source": _UPSERT_SCRIPT, "params": params},
    }
    res = os.update(ALERTS_INDEX, alert_id, body)
    return alert_id, res.get("result") == "created"
