set -euo pipefail
: "${MAXMIND_LICENSE_KEY:?set MAXMIND_LICENSE_KEY first}"

mkdir -p data/enrichment
base="https://download.maxmind.com/app/geoip_download?edition_id"
curl -L -o data/enrichment/GeoLite2-City.mmdb "${base}=GeoLite2-City&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz" \
  && tar -xzf data/enrichment/GeoLite2-City.mmdb -C data/enrichment --strip-components=1 || true
curl -L -o data/enrichment/GeoLite2-ASN.mmdb  "${base}=GeoLite2-ASN&license_key=${MAXMIND_LICENSE_KEY}&suffix=tar.gz" \
  && tar -xzf data/enrichment/GeoLite2-ASN.mmdb  -C data/enrichment --strip-components=1 || true

# Move the .mmdb files to predictable paths if extracted into subfolders
find data/enrichment -name "*.mmdb" -exec bash -c 'f="{}"; bn=$(basename "$f"); mv -f "$f" "data/enrichment/$bn"' \;
echo "[ok] GeoLite2 DBs ready in data/enrichment/"