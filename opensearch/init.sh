#!/bin/sh
# One-shot setup, run by the opensearch-init service on every `docker compose up`.
# 1. Loads every index template in /templates (opensearch/index-templates/*.json).
#    PUT is idempotent: re-running just overwrites the template with the same content.
#    Templates only affect indices created AFTER they are loaded...
# 2. ...so for the single long-lived indices (alerts, incidents) it also pushes the
#    template's mappings onto the existing index. Adding fields is always allowed,
#    so new fields from later stages appear without deleting any data.
set -eu
OS="${OPENSEARCH_URL:-http://opensearch:9200}"
CURL="curl -fsS ${OPENSEARCH_CURL_OPTS:-}"
for f in /templates/*.json; do
  name="$(basename "$f" .json)"
  printf 'PUT _index_template/%s ... ' "$name"
  $CURL -X PUT "$OS/_index_template/$name" \
       -H 'Content-Type: application/json' --data-binary "@$f"
  echo
done

for idx in alerts incidents; do
  if $CURL -o /dev/null -I "$OS/$idx" 2>/dev/null; then
    printf 'PUT %s/_mapping ... ' "$idx"
    # extract the "mappings" object from the template with sed-free JSON slicing
    tr -d '\n' < "/templates/$idx.json" \
      | sed 's/.*"mappings": *\({.*}\) *} *} *$/\1/' > "/tmp/$idx-mapping.json"
    $CURL -X PUT "$OS/$idx/_mapping" -H 'Content-Type: application/json' \
         --data-binary "@/tmp/$idx-mapping.json"
    echo
  fi
done
