#!/bin/sh
# Quit the running guard(s) through their command channels, install, relaunch.
# Run from Terminal.app. Stops only this guard and its Claude Guarded App(s).
set -u
cd "$(dirname "$0")/.." || exit 1
for S in "$HOME/.local/share/claude-official-app" "$HOME/.local/share/claude-official-app-secondary"; do
  if [ -f "$S/state.json" ] && [ -d "$S/commands" ]; then
    sid=$(/usr/bin/python3 -c "import json,sys;print(json.load(open(sys.argv[1])).get('session',''))" "$S/state.json" 2>/dev/null)
    if [ -n "$sid" ]; then
      printf '{"session":"%s","action":"quit"}' "$sid" > "$S/commands/quit-$(date +%s).json"
    fi
  fi
done
i=0; while pgrep -f "$HOME/.local/share/claude-official-app/controller.py" >/dev/null && [ $i -lt 30 ]; do sleep 1; i=$((i+1)); done
pkill -TERM -f "^$HOME/Applications/Claude Official Guard.app/Contents/MacOS/ClaudeOfficialGuard$" 2>/dev/null
sleep 1
/opt/homebrew/bin/python3 -B install.py && claude-official-app
