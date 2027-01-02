#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
MODE="${1:-local}"
cd "$ROOT_DIR"

if [[ "$MODE" != "local" && "$MODE" != "--public" ]]; then
  echo "Usage: $0 [--public]" >&2
  exit 2
fi

command -v docker >/dev/null || { echo "Install Docker Engine first: https://docs.docker.com/engine/install/" >&2; exit 1; }
command -v python3 >/dev/null || { echo "Python 3 is required to generate a secure admin token." >&2; exit 1; }
command -v curl >/dev/null || { echo "curl is required for the post-install health check." >&2; exit 1; }
docker info >/dev/null 2>&1 || { echo "Docker Engine is not running or this user cannot access it." >&2; exit 1; }
docker compose version >/dev/null 2>&1 || {
  echo "Docker Compose v2 plugin is required: https://docs.docker.com/compose/install/linux/" >&2
  exit 1
}

if [[ ! -f .env ]]; then
  cp .env.example .env
fi

TOKEN_STATE="$(python3 - <<'PY'
from pathlib import Path
import secrets

path = Path(".env")
lines = path.read_text().splitlines()
values = {}
for line in lines:
    if line and not line.lstrip().startswith("#") and "=" in line:
        key, value = line.split("=", 1)
        values[key.strip()] = value.strip()

token = values.get("TRUST_OS_ADMIN_TOKEN", "")
created = len(token) < 32 or token.startswith("replace-with")
if created:
    token = secrets.token_urlsafe(48)
updated = []
found = False
for line in lines:
    if line.startswith("TRUST_OS_ADMIN_TOKEN="):
        updated.append(f"TRUST_OS_ADMIN_TOKEN={token}")
        found = True
    else:
        updated.append(line)
if not found:
    updated.append(f"TRUST_OS_ADMIN_TOKEN={token}")
path.write_text("\n".join(updated) + "\n")
path.chmod(0o600)
print(("generated:" if created else "existing:") + token)
PY
)"
TOKEN_STATE="${TOKEN_STATE//$'\n'/}"
ADMIN_TOKEN="${TOKEN_STATE#*:}"
TOKEN_STATUS="${TOKEN_STATE%%:*}"

mkdir -p watch
if [[ "$MODE" == "--public" ]]; then
  DOMAIN="$(python3 - <<'PY'
from pathlib import Path
for line in Path(".env").read_text().splitlines():
    if line.startswith("TRUST_OS_DOMAIN="):
        print(line.split("=", 1)[1].strip())
        break
PY
)"
  [[ -n "$DOMAIN" ]] || { echo "Set TRUST_OS_DOMAIN in .env before public HTTPS install." >&2; exit 1; }
  docker compose --profile public up -d --build
else
  docker compose up -d --build
fi

HTTP_PORT="$(python3 - <<'PY'
from pathlib import Path
port = "8080"
for line in Path(".env").read_text().splitlines():
    if line.startswith("TRUST_OS_HTTP_PORT="):
        port = line.split("=", 1)[1].strip()
print(port)
PY
)"
for attempt in $(seq 1 40); do
  if curl --silent --fail "http://127.0.0.1:${HTTP_PORT}/api/health" >/dev/null; then
    break
  fi
  if [[ "$attempt" == 40 ]]; then
    echo "TRUST OS did not become healthy. Inspect logs with: docker compose logs --tail=100" >&2
    exit 1
  fi
  sleep 2
done

echo "TRUST OS installed and healthy."
if [[ "$MODE" == "--public" ]]; then
  echo "Open: https://${DOMAIN}"
else
  echo "Open: http://127.0.0.1:${HTTP_PORT}"
fi
if [[ "$TOKEN_STATUS" == "generated" ]]; then
  echo "Save this admin token securely; it is also stored in .env:"
  echo "$ADMIN_TOKEN"
fi
echo "Back up: ./scripts/backup.sh"
echo "Update: ./scripts/update.sh"
