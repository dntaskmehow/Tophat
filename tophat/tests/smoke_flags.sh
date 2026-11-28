#!/usr/bin/env bash
# Smoke all primary CLI modes against local lab (127.0.0.1:48777)
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
URL="http://127.0.0.1:48777/sql?id=1"
LOGIN="http://127.0.0.1:48777/login"
TOP="$ROOT/tophat.py"
export PYTHONPATH="$ROOT"

run() {
  echo "========== $* =========="
  python3 "$TOP" "$@" || true
  echo "exit=$?"
  echo
}

run --list-categories --no-banner
run --sync-payloads --no-banner
run -u "$URL" --category sqli_hint --max 5 --stop-on-hit --no-banner
run -u "$URL" --exfil-full --param id --dbms sqlite --dump-dir /tmp/tophat_smoke_exfil --no-banner
run -u "$URL" --production --param id --dump-dir /tmp/tophat_smoke_prod --no-banner
run -u "$URL" --shark --param id --max 20 --dump-dir /tmp/tophat_smoke_shark --no-banner
run -u "$LOGIN" --json-login --json-key username --category json_injection_lite --max 8 --no-banner
run -help --no-banner | head -5
echo "smoke complete"