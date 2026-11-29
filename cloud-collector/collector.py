"""MiniSIEM cloud collector (stage C2): AWS CloudTrail -> OpenSearch `cloud-*`.

Every POLL_INTERVAL seconds, for each region in AWS_CLOUDTRAIL_REGIONS:
  1. call cloudtrail:LookupEvents for events since the region's checkpoint,
     minus a LAG window (CloudTrail delivers events 5-15 min late, so each poll
     looks back far enough to catch late arrivals);
  2. normalize each event into MiniSIEM's field style (see normalize());
  3. bulk-write with the CloudTrail eventID as the document _id using `create`,
     so an event can only ever be stored once: re-reading the overlap window,
     restarts and crashes never produce duplicates (409s are counted, not errors);
  4. save the checkpoint to the state volume.

Runs as the read-only `minisiem-collector` IAM user (cloudtrail:LookupEvents
only) and writes to OpenSearch as the `cloudcollector` account (cloud-* only).
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import logging
import os
import pathlib
import time

import boto3
import requests
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError

logging.basicConfig(
    level=os.environ.get("LOG_LEVEL", "INFO"),
    format="%(asctime)s %(levelname)-5s %(name)s %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
)
log = logging.getLogger("cloud-collector")
logging.getLogger("botocore").setLevel(logging.WARNING)

REGIONS = [r.strip() for r in os.environ.get("AWS_CLOUDTRAIL_REGIONS", "ap-southeast-2,us-east-1").split(",") if r.strip()]
POLL_INTERVAL = int(os.environ.get("POLL_INTERVAL", "60"))
LAG = dt.timedelta(minutes=int(os.environ.get("LAG_MINUTES", "20")))
BACKFILL = dt.timedelta(hours=int(os.environ.get("BACKFILL_HOURS", "24")))
ACCOUNT_LABEL = os.environ.get("AWS_ACCOUNT_LABEL", "account")
STATE_FILE = pathlib.Path(os.environ.get("STATE_FILE", "/data/state.json"))
PAGE_PAUSE = 0.6  # LookupEvents allows ~2 requests/s per region; stay under it

OS_URL = os.environ.get("OPENSEARCH_URL", "https://opensearch:9200").rstrip("/")
os_session = requests.Session()
if os.environ.get("OPENSEARCH_USER"):
    os_session.auth = (os.environ["OPENSEARCH_USER"], os.environ.get("OPENSEARCH_PASSWORD", ""))
if os.environ.get("OPENSEARCH_CA"):
    os_session.verify = os.environ["OPENSEARCH_CA"]


# ---------------------------------------------------------------------------
# normalization: CloudTrail record -> MiniSIEM fields (flat dotted keys, like
# Fluent Bit's records, so detector rules use the same field names)
# ---------------------------------------------------------------------------
def _user_name(ui: dict) -> str | None:
    t = ui.get("type")
    if t == "Root":
        return "root"
    if ui.get("userName"):
        return ui["userName"]
    if t == "AWSService":
        return ui.get("invokedBy")
    arn = ui.get("arn") or ""
    if "/" in arn:                    # assumed-role/Role/session -> Role/session
        return arn.split("/", 1)[1]
    issuer = ((ui.get("sessionContext") or {}).get("sessionIssuer") or {}).get("userName")
    return issuer or ui.get("principalId")


def _is_ip(value: str | None) -> bool:
    try:
        ipaddress.ip_address(value or "")
        return True
    except ValueError:
        return False


def normalize(ct: dict) -> dict:
    ui = ct.get("userIdentity") or {}
    doc = {
        "@timestamp": ct["eventTime"],
        "event.id": ct["eventID"],
        "event.category": "cloud",
        "event.source": ct.get("eventSource"),
        "event.action": ct.get("eventName"),
        "event.outcome": "failure" if ct.get("errorCode") else "success",
        "event.type": ct.get("eventType"),            # AwsApiCall, AwsConsoleSignIn, ...
        "event.read_only": ct.get("readOnly"),
        "host.name": f"aws:{ACCOUNT_LABEL}",
        "user.name": _user_name(ui),
        "user.type": ui.get("type"),                  # Root, IAMUser, AssumedRole, AWSService
        "user.arn": ui.get("arn"),
        "aws.access_key_id": ui.get("accessKeyId"),
        "aws.error_code": ct.get("errorCode"),
        "aws.error_message": ct.get("errorMessage"),
        "aws.mfa_used": (ct.get("additionalEventData") or {}).get("MFAUsed"),
        "aws.request": ct.get("requestParameters"),
        "aws.response": ct.get("responseElements"),
        "user_agent.original": ct.get("userAgent"),
        "cloud.provider": "aws",
        "cloud.region": ct.get("awsRegion"),
        "cloud.account.id": ct.get("recipientAccountId"),
        "message": json.dumps(ct, separators=(",", ":"), sort_keys=True),
    }
    # sourceIPAddress is an IP for API callers, but a service name for AWS
    # services ("cloudtrail.amazonaws.com", "AWS Internal"); only real IPs go
    # into the ip-typed source.ip.
    src = ct.get("sourceIPAddress")
    if _is_ip(src):
        doc["source.ip"] = src
    elif src:
        doc["source.address"] = src
    return {k: v for k, v in doc.items() if v not in (None, "", {}, [])}


# ---------------------------------------------------------------------------
# state (checkpoint per region)
# ---------------------------------------------------------------------------
def load_state() -> dict:
    try:
        return json.loads(STATE_FILE.read_text())
    except (FileNotFoundError, ValueError):
        return {}


def save_state(state: dict) -> None:
    STATE_FILE.parent.mkdir(parents=True, exist_ok=True)
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=2))
    tmp.replace(STATE_FILE)


# ---------------------------------------------------------------------------
# AWS + OpenSearch I/O
# ---------------------------------------------------------------------------
def fetch(client, start: dt.datetime, end: dt.datetime) -> list[dict]:
    """All events in [start, end], following NextToken pages."""
    events, token = [], None
    while True:
        kwargs = {"StartTime": start, "EndTime": end, "MaxResults": 50}
        if token:
            kwargs["NextToken"] = token
        resp = client.lookup_events(**kwargs)
        for e in resp.get("Events", []):
            try:
                events.append(json.loads(e["CloudTrailEvent"]))
            except (KeyError, ValueError):
                log.warning("skipping event without parsable CloudTrailEvent: %s", e.get("EventId"))
        token = resp.get("NextToken")
        if not token:
            return events
        time.sleep(PAGE_PAUSE)


def bulk_create(docs: list[dict]) -> tuple[int, int]:
    """Write docs with _id = event.id via `create`. Returns (created, duplicates)."""
    if not docs:
        return 0, 0
    lines = []
    for d in docs:
        index = "cloud-" + d["@timestamp"][:10].replace("-", ".")
        lines.append(json.dumps({"create": {"_index": index, "_id": d["event.id"]}}))
        lines.append(json.dumps(d))
    r = os_session.post(f"{OS_URL}/_bulk", data="\n".join(lines) + "\n",
                        headers={"Content-Type": "application/x-ndjson"}, timeout=60)
    r.raise_for_status()
    created = dupes = 0
    for item in r.json().get("items", []):
        res = item.get("create", {})
        if res.get("status") == 201:
            created += 1
        elif res.get("status") == 409:
            dupes += 1
        else:
            log.error("bulk create failed for %s: %s", res.get("_id"), res.get("error"))
    return created, dupes


def wait_for_opensearch() -> None:
    for _ in range(60):
        try:
            if os_session.get(f"{OS_URL}/_cluster/health", timeout=5).ok:
                return
        except requests.RequestException:
            pass
        time.sleep(2)
    raise RuntimeError("OpenSearch not reachable")


def poll_region(region: str, client, state: dict) -> None:
    now = dt.datetime.now(dt.timezone.utc)
    last = state.get(region)
    since = dt.datetime.fromisoformat(last) - LAG if last else now - BACKFILL
    events = fetch(client, since, now)
    docs = [normalize(e) for e in events if e.get("eventID") and e.get("eventTime")]
    created, dupes = bulk_create(docs)
    state[region] = now.isoformat()
    newest = max((d["@timestamp"] for d in docs), default=None)
    lag = ""
    if newest:
        age = now - dt.datetime.fromisoformat(newest.replace("Z", "+00:00"))
        lag = f", newest event {int(age.total_seconds() // 60)} min old"
    log.log(logging.INFO if created else logging.DEBUG,
            "%s: %d events in window, %d new, %d already stored%s",
            region, len(docs), created, dupes, lag)


def main() -> None:
    log.info("starting: regions=%s interval=%ss lag=%s backfill=%s",
             ",".join(REGIONS), POLL_INTERVAL, LAG, BACKFILL)
    wait_for_opensearch()
    # adaptive retry mode backs off automatically on ThrottlingException
    cfg = Config(retries={"mode": "adaptive", "max_attempts": 8})
    clients = {r: boto3.client("cloudtrail", region_name=r, config=cfg) for r in REGIONS}
    state = load_state()
    while True:
        for region, client in clients.items():
            try:
                poll_region(region, client, state)
                save_state(state)
            except (ClientError, BotoCoreError) as e:
                log.error("%s: AWS error, will retry next cycle: %s", region, e)
            except requests.RequestException as e:
                log.error("%s: OpenSearch error, will retry next cycle: %s", region, e)
        time.sleep(POLL_INTERVAL)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
