#!/usr/bin/env bash
# Peer forced-command entrypoint: keep stdin intact for Python (avoid heredoc eating stdin).
set -euo pipefail
exec /usr/bin/python3 /usr/local/sbin/ban-sync-peer.py
