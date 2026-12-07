#!/bin/bash
# Installs keyz as a menu bar app that starts at login.
set -euo pipefail
umask 077
DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.local.keyz"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"
LOG="$HOME/Library/Logs/keyz.log"

[ -x "$DIR/.venv/bin/python" ] || /usr/bin/env python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install -q --disable-pip-version-check --only-binary=:all: -r "$DIR/requirements.txt"

mkdir -p "$HOME/Library/LaunchAgents" "$HOME/Library/Logs"
# Build the plist with plistlib so unusual folder names can't break or inject into it.
"$DIR/.venv/bin/python" - "$PLIST" "$LABEL" "$DIR" "$LOG" <<'PY'
import plistlib, sys
path, label, d, log = sys.argv[1:]
with open(path, "wb") as f:
    plistlib.dump({"Label": label,
                   "ProgramArguments": [f"{d}/.venv/bin/python", f"{d}/keyz.py"],
                   "RunAtLoad": True, "KeepAlive": {"SuccessfulExit": False},
                   "ProcessType": "Interactive", "StandardErrorPath": log}, f)
PY
chmod 600 "$PLIST"

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do   # wait for the old instance to unload
  launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || break; sleep 0.5
done
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "keyz installed: look for 🔑 in your menu bar. It will start at every login."
