#!/bin/sh
# One-shot setup, run by the opensearch-init service on every `docker compose up`.
# Loads every index template in /templates (opensearch/index-templates/*.json).
# PUT is idempotent: re-running just overwrites the template with the same content.
# Templates only affect indices created AFTER they are loaded.
set -eu
OS="${OPENSEARCH_URL:-http://opensearch:9200}"
for f in /templates/*.json; do
  name="$(basename "$f" .json)"
  printf 'PUT _index_template/%s ... ' "$name"
  curl -fsS -X PUT "$OS/_index_template/$name" \
       -H 'Content-Type: application/json' --data-binary "@$f"
  echo
done
