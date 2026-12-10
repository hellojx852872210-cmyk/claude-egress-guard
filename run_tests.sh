#!/bin/sh
# Unit tests. They use testdata/config.json (documentation IP ranges only) and a
# dead proxy so nothing can reach the network by accident.
set -eu
cd "$(dirname "$0")"
[ -x build/ClaudeOfficialGuard ] || ./build.sh
export CLAUDE_EGRESS_GUARD_CONFIG="$PWD/testdata/config.json"
export HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 NO_PROXY=127.0.0.1,localhost
PY="${PYTHON:-python3}"
"$PY" -B -m unittest test_config test_core test_exit_probe test_import_local test_isolation_gate \
    test_isolation_keychain test_asar_overlay test_runtime
node --test patches/test_guard_bootstrap.cjs
echo "ALL TESTS PASSED"
