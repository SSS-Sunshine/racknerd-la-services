#!/bin/sh
# sing-box (s-ui) does not hot-reload symlinked Let's Encrypt shortlived IP certs;
# restart s-ui and the subscription proxy whenever the primary IP lineage renews.
set -eu

TARGET_LINEAGE="${CERT_LINEAGE_MATCH:-*/192.0.2.10}"

case "${RENEWED_LINEAGE:-}" in
  $TARGET_LINEAGE)
    systemctl restart s-ui.service
    sleep 3
    systemctl try-restart s-ui-clash-sub-proxy.service
    ;;
esac
