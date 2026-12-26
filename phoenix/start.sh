#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

if [ ! -f .env ]; then
  printf 'Run ./setup.sh first.\n' >&2
  exit 1
fi

PYTHON_BIN="${PYTHON:-python3}"
if [ -x backend/.venv/bin/python ]; then
  PYTHON_BIN="$ROOT/backend/.venv/bin/python"
fi
if ! "$PYTHON_BIN" -c 'import fastapi, jwt, uvicorn' >/dev/null 2>&1; then
  printf 'Phoenix backend dependencies are missing. Install backend/requirements.txt first.\n' >&2
  exit 1
fi
if [ ! -d dashboard/node_modules ]; then
  printf 'Dashboard dependencies are missing. Run ./setup.sh first.\n' >&2
  exit 1
fi
if [ ! -d ../Phoenix-Test-Website/node_modules ]; then
  printf 'Demo website dependencies are missing. Run ./setup.sh first.\n' >&2
  exit 1
fi

for port in 8000 3001; do
  if "$PYTHON_BIN" - "$port" <<'PY'
import socket, sys
sock = socket.socket()
sock.settimeout(0.2)
try:
    result = sock.connect_ex(("127.0.0.1", int(sys.argv[1])))
except OSError:
    result = 1
finally:
    sock.close()
raise SystemExit(0 if result == 0 else 1)
PY
  then
    printf 'Port %s is already in use. Stop the existing service before starting Phoenix.\n' "$port" >&2
    exit 1
  fi
done
(
  cd backend
  exec "$PYTHON_BIN" -m uvicorn main:app --host 127.0.0.1 --port 8000
) &
backend_pid=$!

(
  cd dashboard
  export HOST=127.0.0.1
  export NEXT_PUBLIC_API_URL=http://localhost:8000
  export NEXT_TELEMETRY_DISABLED=1
  exec env -u GEMINI_API_KEY -u PHOENIX_JWT_SECRET -u PHOENIX_ADMIN_KEY -u PHOENIX_AGENT_TOKEN npm run dev:3001
) &
dashboard_pid=$!

cleanup() {
  kill "$dashboard_pid" "$backend_pid" 2>/dev/null || true
  wait "$dashboard_pid" 2>/dev/null || true
  wait "$backend_pid" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

printf 'Phoenix dashboard: http://localhost:3001\n'
printf 'Phoenix API:       http://localhost:8000\n'
printf 'Press Ctrl-C to stop both local services.\n'

ready=0
for attempt in $(seq 1 30); do
  if "$PYTHON_BIN" - <<'PY'
import urllib.request
try:
    with urllib.request.urlopen("http://127.0.0.1:8000/health", timeout=1) as response:
        raise SystemExit(0 if response.status == 200 else 1)
except Exception:
    raise SystemExit(1)
PY
  then
    ready=1
    break
  fi
  sleep 1
done
if [ "$ready" -ne 1 ]; then
  printf 'Phoenix backend did not become healthy. Check its startup output.\n' >&2
  exit 1
fi

wait -n "$backend_pid" "$dashboard_pid"
