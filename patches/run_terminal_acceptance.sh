#!/bin/sh
# Run in a normal terminal (not a sandboxed agent session): startup smoke, then
# the account-free loopback probe. Never touches an instance proxy, other clients or real accounts.
cd "$(dirname "$0")/.." || exit 1
APP="build/Claude Guarded Candidate.app/Contents/MacOS/Claude"
# Local build artifact: drop quarantine (otherwise silent SIGKILL, no crash report).
find "build/Claude Guarded Candidate.app" -xattrname com.apple.quarantine \
  -exec xattr -s -d com.apple.quarantine {} \;
T=$(mktemp -d /tmp/claudeguarded-smoke-XXXX) || exit 1
mkdir -p "$T/home" "$T/tmp"
env -i PATH=/usr/bin:/bin HOME="$T/home" CFFIXED_USER_HOME="$T/home" TMPDIR="$T/tmp/" \
  "$APP" --user-data-dir="$T/profile" >"$T/console.log" 2>&1
rc=$?
echo "smoke rc=$rc (expect 78: production entry refuses to start without a fixed proxy)"
if [ "$rc" -ne 78 ]; then
  tail -20 "$T/console.log"
  ls -t "$HOME/Library/Logs/DiagnosticReports/" | grep '^Claude' | head -1
  exit 1
fi
rm -rf "$T"
/usr/bin/python3 -B -m patches.run_local_probe
