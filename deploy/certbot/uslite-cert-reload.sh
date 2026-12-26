#!/usr/bin/env bash
# Atomic certificate deployment hook for secondary dual-stack node (Caddy + s-ui).
# Stages both files before renaming so sing-box never reads a mismatched cert/key pair.
set -euo pipefail

LINEAGE="${RENEWED_LINEAGE:-/etc/letsencrypt/live/198.51.100.10}"
DEST="${CERT_DEST_DIR:-/etc/ssl/uslite}"

[ -f "$LINEAGE/fullchain.pem" ] || exit 0
mkdir -p "$DEST"

install -m 640 -o root -g caddy "$LINEAGE/privkey.pem"   "$DEST/.privkey.new"
install -m 644 -o root -g caddy "$LINEAGE/fullchain.pem" "$DEST/.fullchain.new"
mv -f "$DEST/.privkey.new"   "$DEST/privkey.pem"
mv -f "$DEST/.fullchain.new" "$DEST/fullchain.pem"

systemctl reload caddy.service 2>/dev/null || systemctl restart caddy.service 2>/dev/null || true
if systemctl is-active --quiet s-ui.service; then
  systemctl restart s-ui.service 2>/dev/null || true
fi
