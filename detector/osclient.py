"""Tiny OpenSearch client over `requests`.

Deliberately thin and dependency-light (no opensearch-py) so every call is
visible and easy to follow. Talks HTTPS to OpenSearch, verifying the server
certificate against the project CA, as the `detector` service account.
"""
from __future__ import annotations

import logging
import os
import time

import requests

log = logging.getLogger("detector.os")


class OpenSearch:
    def __init__(self, url: str, timeout: int = 30):
        self.url = url.rstrip("/")
        self.timeout = timeout
        self.session = requests.Session()
        # HTTPS + the detector's own least-privilege account (see docker-compose.yml)
        if os.environ.get("OPENSEARCH_USER"):
            self.session.auth = (os.environ["OPENSEARCH_USER"], os.environ.get("OPENSEARCH_PASSWORD", ""))
        if os.environ.get("OPENSEARCH_CA"):
            self.session.verify = os.environ["OPENSEARCH_CA"]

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

    def get(self, index: str, doc_id: str) -> dict | None:
        """Fetch one document's _source, or None if it does not exist."""
        r = self.session.get(f"{self.url}/{index}/_doc/{doc_id}", timeout=self.timeout)
        if r.status_code == 404:
            return None
        r.raise_for_status()
        return r.json().get("_source")

    def put(self, index: str, doc_id: str, doc: dict, seq_no=None, primary_term=None) -> bool:
        """Index a whole document. With seq_no/primary_term it only succeeds if
        nobody changed the doc since it was read (returns False on conflict)."""
        params = {}
        if seq_no is not None:
            params = {"if_seq_no": seq_no, "if_primary_term": primary_term}
        r = self.session.put(f"{self.url}/{index}/_doc/{doc_id}", json=doc,
                             params=params, timeout=self.timeout)
        if r.status_code == 409:
            return False
        r.raise_for_status()
        return True

    def refresh(self, index: str) -> None:
        """Make recent writes searchable now (best effort)."""
        try:
            self.session.post(f"{self.url}/{index}/_refresh", timeout=self.timeout)
        except requests.RequestException:
            pass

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
