#!/usr/bin/env bash
# Daily atomic updater for GeoIP, GeoSite, Country, and ASN databases served via /geox/.
set -euo pipefail

DEST="${GEOX_DEST:-/var/lib/geox}"
TMP=$(mktemp -d /tmp/geox-upd.XXXXXX)
trap 'rm -rf "$TMP"' EXIT
mkdir -p "$DEST"

BASE="https://github.com/MetaCubeX/meta-rules-dat/releases/latest/download"
FILES=(
  "geoip.dat:1000000:raw"
  "geosite.dat:500000:raw"
  "country.mmdb:1000000:mmdb"
  "GeoLite2-ASN.mmdb:1000000:mmdb"
)

verify_mmdb() {
  python3 - "$1" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
assert data.rfind(b"\xab\xcd\xefMaxMind.com") != -1, "invalid mmdb metadata"
PY
}

updated=0
for spec in "${FILES[@]}"; do
  IFS=: read -r name min_bytes kind <<<"$spec"
  tmpf="$TMP/$name"
  if curl -4 -fsSL --retry 3 --retry-delay 3 --max-time 120 -o "$tmpf" "${BASE}/${name}"; then
    sz=$(stat -c%s "$tmpf")
    if [ "$sz" -lt "$min_bytes" ]; then
      echo "[WARN] $name too small ($sz < $min_bytes), keeping previous" >&2
      continue
    fi
    if [ "$kind" = "mmdb" ]; then
      verify_mmdb "$tmpf"
    fi
    chmod 644 "$tmpf"
    mv -f "$tmpf" "$DEST/$name"
    updated=$((updated + 1))
    echo "[OK] updated $name ($sz bytes)"
  else
    echo "[WARN] failed to download $name, keeping previous" >&2
  fi
done
echo "[DONE] updated=$updated dest=$DEST"
