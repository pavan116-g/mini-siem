"""Mini SIEM detector.

Loads YAML rules, then every POLL_INTERVAL seconds evaluates each rule against
OpenSearch and writes/refreshes deduplicated alerts in the `alerts` index,
then correlates related alerts into multi-stage incidents (`incidents` index).
"""
from __future__ import annotations

import logging
import os as _os
import pathlib
import sys
import time

import yaml

from correlate import correlate
from engine import ENGINES, write_alert
from intel import INTEL
from osclient import OpenSearch
from tickets import create_or_update_ticket

logging.basicConfig(
    level=_os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-5s %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger("detector")

OPENSEARCH_URL = _os.environ.get("OPENSEARCH_URL", "http://opensearch:9200")
POLL_INTERVAL = int(_os.environ.get("POLL_INTERVAL", "30"))
RULES_DIR = pathlib.Path(_os.environ.get("RULES_DIR", "/app/rules"))

REQUIRED = {"id", "name", "severity", "type"}
VALID_SEVERITY = {"low", "medium", "high", "critical"}


def load_rules(path: pathlib.Path) -> list[dict]:
    rules = []
    for f in sorted(path.glob("*.y*ml")):
        doc = yaml.safe_load(f.read_text())
        if not doc:
            continue
        missing = REQUIRED - doc.keys()
        if missing:
            log.error("rule %s missing fields %s - skipped", f.name, missing)
            continue
        if doc["type"] not in ENGINES:
            log.error("rule %s has unknown type '%s' - skipped", f.name, doc["type"])
            continue
        if doc["severity"] not in VALID_SEVERITY:
            log.error("rule %s has bad severity '%s' - skipped", f.name, doc["severity"])
            continue
        bad_mitre = [m for m in doc.get("mitre") or []
                     if not isinstance(m, dict) or not {"id", "name", "tactic"} <= m.keys()]
        if bad_mitre:
            log.error("rule %s has malformed mitre entries %s - skipped", f.name, bad_mitre)
            continue
        if not doc.get("enabled", True):
            log.info("rule %s (%s) disabled - skipped", doc["id"], doc["name"])
            continue
        rules.append(doc)
        log.info("loaded %s %s [%s/%s]", doc["id"], doc["name"], doc["type"], doc["severity"])
    return rules


def evaluate(rules: list[dict], client: OpenSearch) -> None:
    INTEL.refresh()   # no-op unless an hour has passed
    now = time.time()
    total_new = 0
    for rule in rules:
        try:
            candidates = ENGINES[rule["type"]](rule, client)
        except Exception:  # one bad rule must not kill the loop
            log.exception("rule %s failed to evaluate", rule["id"])
            continue
        for cand in candidates:
            try:
                alert_id, created = write_alert(client, cand, now)
            except Exception:
                log.exception("failed to write alert for %s", rule["id"])
                continue
            total_new += created
            try:  # every alert also opens (or extends) a ticket
                tid, what = create_or_update_ticket(client, cand, alert_id)
                if what != "unchanged":
                    log.warning("ticket %s %s (%s)", tid, what, rule["id"])
            except Exception:
                log.exception("failed to create/update ticket for %s", rule["id"])
            log.log(
                logging.WARNING if created else logging.INFO,
                "%s %s (count=%d, id=%s)",
                "ALERT" if created else "refresh",
                cand.describe(), cand.count, alert_id,
            )
    try:
        new_inc = correlate(client)
    except Exception:
        log.exception("incident correlation failed")
        new_inc = 0
    if total_new or new_inc:
        log.warning("cycle done: %d new alert(s), %d new incident(s)", total_new, new_inc)
    else:
        log.info("cycle done: no new alerts")


def main() -> int:
    log.info("detector starting; OpenSearch=%s interval=%ds", OPENSEARCH_URL, POLL_INTERVAL)
    client = OpenSearch(OPENSEARCH_URL)
    client.wait_until_ready()
    INTEL.refresh(force=True)

    rules = load_rules(RULES_DIR)
    if not rules:
        log.error("no usable rules in %s - exiting", RULES_DIR)
        return 1
    log.info("%d rule(s) active", len(rules))

    while True:
        evaluate(rules, client)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        pass
