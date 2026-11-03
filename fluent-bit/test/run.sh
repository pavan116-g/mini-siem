#!/usr/bin/env bash
# Run the Fluent Bit parsing chain against test/sample-auth.log and print one
# JSON object per line. Needs only Docker; does not touch OpenSearch.
set -euo pipefail
here="$(cd "$(dirname "$0")/.." && pwd)"
image="$(grep -oE 'fluent/fluent-bit:[0-9.]+' "$here/../docker-compose.yml" | head -1)"
docker run --rm -e LOG_HOST_NAME=test-host -v "$here:/fluent-bit/etc:ro" "$image" \
  -c /fluent-bit/etc/test/test.conf 2>&1 | grep '^{'
