#!/usr/bin/env bash
set -euo pipefail

# --- config you can edit ---
HOST="144.202.75.221"
ES_SCHEME="https"           # use "https" if ES is HTTPS
ES_PORT="64297"
INDEX_PATTERN="*suricata*"
HOURS_BACK="72"
OUT="data/samples/raw.ndjson"
USER="max"
# ---------------------------

mkdir -p "$(dirname "$OUT")"

# prompt for password without echoing to terminal
read -s -p "Elastic password: " PASS
echo

ES_URL="${ES_SCHEME}://${HOST}:${ES_PORT}"

# If using self-signed HTTPS, add: curl -k ...
curl -s -u "$USER:$PASS" "${ES_URL}/${INDEX_PATTERN}/_search?scroll=1m" \
  -H 'Content-Type: application/json' \
  -d "{ \"size\": 1000, \"sort\": [{ \"@timestamp\": \"asc\" }], \"query\": { \"range\": { \"@timestamp\": { \"gte\": \"now-${HOURS_BACK}h\" } } } }" \
| jq -r '.hits.hits[]._source | @json' > "$OUT"

echo "[ok] wrote $OUT"

