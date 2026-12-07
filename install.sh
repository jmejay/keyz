#!/bin/bash
# Installs keyz as a menu bar app that starts at login.
set -euo pipefail
DIR="$(cd "$(dirname "$0")" && pwd)"
LABEL="com.local.keyz"
PLIST="$HOME/Library/LaunchAgents/$LABEL.plist"

[ -x "$DIR/.venv/bin/python" ] || python3 -m venv "$DIR/.venv"
"$DIR/.venv/bin/pip" install -q --disable-pip-version-check rumps cryptography

mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PL
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key><array>
    <string>$DIR/.venv/bin/python</string><string>$DIR/keyz.py</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><dict><key>SuccessfulExit</key><false/></dict>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>/tmp/keyz.log</string>
</dict></plist>
PL

launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
for _ in 1 2 3 4 5 6 7 8 9 10; do   # wait for the old instance to unload
  launchctl print "gui/$(id -u)/$LABEL" >/dev/null 2>&1 || break; sleep 0.5
done
launchctl bootstrap "gui/$(id -u)" "$PLIST"
echo "keyz installed: look for 🔑 in your menu bar. It will start at every login."
