"""Enrichment: GeoIP (DB-IP Lite country) + threat-intel blocklist.

Both data sets are downloaded on first start into INTEL_DIR (a Docker volume)
and refreshed when stale, so the detector works offline after the first run:

  GeoIP      DB-IP "IP to Country Lite" (free, CC BY 4.0), monthly file
             https://db-ip.com/db/download/ip-to-country-lite
  Blocklist  FireHOL level1 (aggregated attack/abuse sources), refreshed daily
             https://iplists.firehol.org/?ipset=firehol_level1
             + a hand-kept local list (detector/intel/local-blocklist.txt)

FireHOL level1 also lists private/bogon ranges (10/8, 192.168/16, ...). Those
are dropped here, otherwise every lab event would look malicious; the local
list is the place to flag lab addresses on purpose.
"""
from __future__ import annotations

import datetime as dt
import gzip
import ipaddress
import logging
import os
import pathlib
import time

import requests

log = logging.getLogger("detector.intel")

INTEL_DIR = pathlib.Path(os.environ.get("INTEL_DIR", "/data/intel"))
LOCAL_LIST = pathlib.Path(os.environ.get("LOCAL_BLOCKLIST", "/app/intel/local-blocklist.txt"))
FIREHOL_URL = "https://iplists.firehol.org/files/firehol_level1.netset"
DBIP_URL = "https://download.db-ip.com/free/dbip-country-lite-{ym}.mmdb.gz"
GEO_FILE = INTEL_DIR / "dbip-country-lite.mmdb"
FIREHOL_FILE = INTEL_DIR / "firehol_level1.netset"
GEO_MAX_AGE = 35 * 86400
FIREHOL_MAX_AGE = 86400


def _stale(path: pathlib.Path, max_age: int) -> bool:
    return not path.exists() or time.time() - path.stat().st_mtime > max_age


def _download(url: str, dest: pathlib.Path, gunzip: bool = False) -> bool:
    try:
        r = requests.get(url, timeout=60, headers={"User-Agent": "mini-siem-detector"})
        r.raise_for_status()
        data = gzip.decompress(r.content) if gunzip else r.content
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(data)
        tmp.replace(dest)
        log.info("downloaded %s (%d bytes)", dest.name, len(data))
        return True
    except Exception as e:  # offline is fine: keep the cached copy
        log.warning("could not download %s: %s", url, e)
        return False


def _is_public(net: ipaddress._BaseNetwork) -> bool:
    return not (net.is_private or net.is_reserved or net.is_loopback
                or net.is_multicast or net.is_link_local or net.is_unspecified)


class Intel:
    def __init__(self):
        INTEL_DIR.mkdir(parents=True, exist_ok=True)
        self.geo = None
        self.entries: list[tuple[ipaddress._BaseNetwork, str]] = []  # (net, reason)
        self.loaded_at = 0.0

    # ---- loading -----------------------------------------------------------
    def refresh(self, force: bool = False) -> None:
        """(Re)load data if files are stale or it's been an hour. Cheap to call."""
        if not force and time.time() - self.loaded_at < 3600:
            return
        self._load_geo()
        self._load_blocklist()
        self.loaded_at = time.time()

    def _load_geo(self) -> None:
        if _stale(GEO_FILE, GEO_MAX_AGE):
            today = dt.date.today()
            prev = (today.replace(day=1) - dt.timedelta(days=1))
            for d in (today, prev):  # this month's file may not be out yet
                if _download(DBIP_URL.format(ym=d.strftime("%Y-%m")), GEO_FILE, gunzip=True):
                    break
        if GEO_FILE.exists():
            try:
                import maxminddb
                self.geo = maxminddb.open_database(str(GEO_FILE))
            except Exception as e:
                log.warning("GeoIP database unusable: %s", e)

    def _load_blocklist(self) -> None:
        if _stale(FIREHOL_FILE, FIREHOL_MAX_AGE):
            _download(FIREHOL_URL, FIREHOL_FILE)
        entries = []
        dropped = 0
        if FIREHOL_FILE.exists():
            for line in FIREHOL_FILE.read_text().splitlines():
                line = line.strip()
                if not line or line.startswith("#"):
                    continue
                try:
                    net = ipaddress.ip_network(line, strict=False)
                except ValueError:
                    continue
                if _is_public(net):
                    entries.append((net, "FireHOL level1"))
                else:
                    dropped += 1
        if LOCAL_LIST.exists():
            for line in LOCAL_LIST.read_text().splitlines():
                value, _, reason = line.partition("#")
                value = value.strip()
                if not value:
                    continue
                try:
                    net = ipaddress.ip_network(value, strict=False)
                except ValueError:
                    log.warning("bad entry in %s: %r", LOCAL_LIST.name, value)
                    continue
                entries.append((net, "local: " + (reason.strip() or "listed")))
        self.entries = entries
        log.info("blocklist: %d networks loaded (%d private/bogon ranges ignored)", len(entries), dropped)

    # ---- lookups -----------------------------------------------------------
    def cidrs(self) -> list[str]:
        """All blocklisted networks as strings, for an OpenSearch `terms` query."""
        return [str(n) for n, _ in self.entries]

    def match(self, ip: str) -> list[str]:
        """Reasons this IP is blocklisted (empty list if it isn't)."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return []
        return sorted({reason for net, reason in self.entries
                       if addr.version == net.version and addr in net})

    def geo_of(self, ip: str) -> dict | None:
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        if addr.is_private or addr.is_loopback or addr.is_link_local:
            return {"country_name": "Private network"}
        if not self.geo:
            return None
        rec = self.geo.get(ip) or {}
        c = rec.get("country") or {}
        if not c:
            return None
        return {"country_iso_code": c.get("iso_code"),
                "country_name": (c.get("names") or {}).get("en")}

    def enrich_ip(self, ip: str | None) -> dict:
        """{'geo': {...}|None, 'intel': [reasons]} for one source IP."""
        if not ip:
            return {"geo": None, "intel": []}
        return {"geo": self.geo_of(ip), "intel": self.match(ip)}


INTEL = Intel()
