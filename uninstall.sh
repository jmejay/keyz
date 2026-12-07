#!/bin/bash
LABEL="com.local.keyz"
launchctl bootout "gui/$(id -u)/$LABEL" 2>/dev/null || true
rm -f "$HOME/Library/LaunchAgents/$LABEL.plist"
echo "keyz removed from login items (files in this folder are untouched)."
