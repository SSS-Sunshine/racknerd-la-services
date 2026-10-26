#!/bin/sh
set -eu

systemctl stop s-ui
restart_sui() {
    systemctl start s-ui
    systemctl start s-ui-clash-sub-proxy
}
trap restart_sui EXIT
trap 'exit 1' HUP INT TERM

python3 /usr/local/libexec/s-ui-reset-shared-clients-monthly.py
