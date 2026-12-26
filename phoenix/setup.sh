#!/usr/bin/env bash
# One-time setup. Safe to run again: existing settings are kept.
set -euo pipefail
cd -- "$(dirname -- "${BASH_SOURCE[0]}")"

for tool in python3 npm openssl; do
  command -v "$tool" >/dev/null || { echo "Please install $tool first." >&2; exit 1; }
done

[ -f .env ] || cp .env.example .env
chmod 600 .env
for name in PHOENIX_ADMIN_KEY; do
  if ! grep -q "^$name=." .env; then
    value="$(openssl rand -hex 32)"
    grep -v "^$name=" .env > .env.tmp || true
    printf '%s=%s\n' "$name" "$value" >> .env.tmp
    mv .env.tmp .env
    chmod 600 .env
  fi
done

[ -d backend/.venv ] || python3 -m venv backend/.venv
backend/.venv/bin/python -m pip install -q -r backend/requirements.txt
if ! grep -q '^PHOENIX_CREDENTIAL_ENCRYPTION_KEY=.' .env; then
  value="$(backend/.venv/bin/python -c 'from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())')"
  grep -v '^PHOENIX_CREDENTIAL_ENCRYPTION_KEY=' .env > .env.tmp || true
  printf 'PHOENIX_CREDENTIAL_ENCRYPTION_KEY=%s\n' "$value" >> .env.tmp
  mv .env.tmp .env
  chmod 600 .env
fi
(cd dashboard && npm ci --silent)
(cd ../Phoenix-Test-Website && npm ci --silent)

if command -v docker >/dev/null && docker info >/dev/null 2>&1; then
  docker build -q -t phoenix-sandbox docker/test-environment
else
  echo "Docker is not running. Scans will work; run setup.sh again later so fixes can be tested."
fi

echo "Done. Your admin key is the PHOENIX_ADMIN_KEY line in phoenix/.env. Now run ./start.sh"
