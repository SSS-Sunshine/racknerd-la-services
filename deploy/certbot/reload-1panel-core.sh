#!/bin/sh
set -eu
src="${RENEWED_LINEAGE:-/etc/letsencrypt/live/example}"
dst=/opt/1panel/secret
test -r "$src/fullchain.pem"
test -r "$src/privkey.pem"
install -m 600 "$src/fullchain.pem" "$dst/server.crt.new"
install -m 600 "$src/privkey.pem" "$dst/server.key.new"
mv -f "$dst/server.crt.new" "$dst/server.crt"
mv -f "$dst/server.key.new" "$dst/server.key"
systemctl try-restart 1panel-core.service
