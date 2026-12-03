#!/bin/sh
# NetWatch scheduled scan entry point (systemd oneshot / cron).
# Adjust NETWATCH_HOME to the directory holding the venv, config.json and data/.
set -eu

NETWATCH_HOME="${NETWATCH_HOME:-/opt/netwatch}"
CONFIG="${NETWATCH_HOME}/config.json"

cd "$NETWATCH_HOME"
if [ -x "$NETWATCH_HOME/.venv/bin/netwatch" ]; then
    exec "$NETWATCH_HOME/.venv/bin/netwatch" scan --config "$CONFIG"
fi
exec netwatch scan --config "$CONFIG"
