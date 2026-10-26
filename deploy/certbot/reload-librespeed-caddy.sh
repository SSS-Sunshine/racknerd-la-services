#!/bin/sh
set -eu

src="${RENEWED_LINEAGE:-/etc/letsencrypt/live/example}"
dst="/etc/caddy/certs/librespeed"

test -r "$src/fullchain.pem"
test -r "$src/privkey.pem"
install -d -o root -g caddy -m 0750 "$dst"
install -o root -g caddy -m 0644 "$src/fullchain.pem" "$dst/fullchain.pem.new"
install -o root -g caddy -m 0640 "$src/privkey.pem" "$dst/privkey.pem.new"
mv -f "$dst/fullchain.pem.new" "$dst/fullchain.pem"
mv -f "$dst/privkey.pem.new" "$dst/privkey.pem"

if systemctl is-active --quiet caddy.service; then
    systemctl reload caddy.service
fi
