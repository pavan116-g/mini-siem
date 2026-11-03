"""Tiny OpenSearch client over `requests`.

Deliberately thin and dependency-light (no opensearch-py) so every call is
visible and easy to follow. Security plugin is disabled in this dev stack, so
there are no credentials or TLS.
"""
from __future__ import annotations

import logging
import time

import requests

log = logging.getLogger("detector.os")


class OpenSearch:
    def __init__(self, url: str, timeout: int = 30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()

    # ---- lifecycle --------------------------------------------------------
    def wait_until_ready(self, retries: int = 60, delay: float = 2.0) -> None:
        """Block until the cluster answers with at least 'yellow' health."""
        for attempt in range(1, retries + 1):
            try:
                r = self.session.get(
                    f"{self.url}/_cluster/health",
                    params={"wait_for_status": "yellow", "timeout": "5s"},
                    timeout=self.timeout,
                )
                if r.ok:
                    log.info("OpenSearch is ready (%s)", r.json().get("status"))
                    return
            except requests.RequestException as e:
                log.debug("waiting for OpenSearch: %s", e)
            time.sleep(delay)
        raise RuntimeError(f"OpenSearch not ready at {self.url} after {retries} tries")

    # ---- queries ----------------------------------------------------------
    def search(self, index: str, body: dict) -> dict:
        r = self.session.post(
            f"{self.url}/{index}/_search",
            json=body,
            params={"allow_no_indices": "true", "ignore_unavailable": "true"},
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()

    def update(self, index: str, doc_id: str, body: dict) -> dict:
        """Scripted upsert for one alert document."""
        r = self.session.post(
            f"{self.url}/{index}/_update/{doc_id}",
            json=body,
            params={"retry_on_conflict": 3},
            timeout=self.timeout,
        )
        r.raise_for_status()
        return r.json()
