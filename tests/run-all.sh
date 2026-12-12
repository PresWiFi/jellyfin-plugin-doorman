#!/usr/bin/env bash
# Full test run: for each signing algorithm, fresh Jellyfin + mock IdP, then e2e.py (and browser.mjs if available).
# Usage: tests/run-all.sh <jellyfin-dir> <work-dir> [ffmpeg]
set -uo pipefail
JF=$1; WORK=$2; FFMPEG=${3:-}
HERE=$(cd "$(dirname "$0")/.." && pwd)
rc=0
for alg in RS256 ES256 HS256; do
  echo "=== $alg"
  rm -rf "$WORK"; mkdir -p "$WORK"
  python3 "$HERE/tests/mock_idp.py" --port 9000 --alg "$alg" > "$WORK.idp.log" 2>&1 & idp=$!
  FFMPEG=$FFMPEG "$HERE/tests/run-jellyfin.sh" "$JF" "$WORK" > "$WORK.jf.log" 2>&1 & jf=$!
  for _ in $(seq 120); do grep -q "Startup complete" "$WORK.jf.log" 2>/dev/null && break; read -rt 1 <> <(:) || true; done
  python3 "$HERE/tests/e2e.py" --media "$WORK/media" | grep -E "FAIL|passed" || rc=1
  if [ "$alg" = RS256 ] && [ -n "${NODE_PATH:-}" ] && [ -n "${CHROME:-}" ]; then
    node "$HERE/tests/browser.mjs" | grep -E "FAIL|passed|failed" || rc=1
  fi
  kill $jf $idp 2>/dev/null; wait $jf $idp 2>/dev/null
done
exit $rc
