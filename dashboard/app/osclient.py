"""Minimal OpenSearch client for the dashboard (search / get / update).

Connects over HTTPS with the dashboard's own service account (OPENSEARCH_USER /
OPENSEARCH_PASSWORD) and verifies the server certificate against the project CA.
"""
from __future__ import annotations

import os
import requests

URL = os.environ.get("OPENSEARCH_URL", "https://opensearch:9200").rstrip("/")
CA = os.environ.get("OPENSEARCH_CA", "")
_USER = os.environ.get("OPENSEARCH_USER", "")
_PASSWORD = os.environ.get("OPENSEARCH_PASSWORD", "")

_session = requests.Session()
if _USER:
    _session.auth = (_USER, _PASSWORD)
if CA:
    _session.verify = CA
_TIMEOUT = 30


def search(index: str, body: dict) -> dict:
    r = _session.post(
        f"{URL}/{index}/_search",
        json=body,
        params={"allow_no_indices": "true", "ignore_unavailable": "true"},
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()


def get(index: str, doc_id: str) -> dict | None:
    r = _session.get(f"{URL}/{index}/_doc/{doc_id}", timeout=_TIMEOUT)
    if r.status_code == 404:
        return None
    r.raise_for_status()
    return r.json()


def update(index: str, doc_id: str, doc: dict) -> dict:
    r = _session.post(
        f"{URL}/{index}/_update/{doc_id}",
        json={"doc": doc},
        params={"refresh": "true", "retry_on_conflict": 3},
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()


def script_update(index: str, doc_id: str, source: str, params: dict) -> dict:
    r = _session.post(
        f"{URL}/{index}/_update/{doc_id}",
        json={"script": {"lang": "painless", "source": source, "params": params}},
        params={"refresh": "true", "retry_on_conflict": 3},
        timeout=_TIMEOUT,
    )
    r.raise_for_status()
    return r.json()
