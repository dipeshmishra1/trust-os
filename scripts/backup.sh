#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ ! -f .env ]]; then
  echo "No .env found. Run scripts/install.sh first." >&2
  exit 1
fi
command -v python3 >/dev/null || { echo "Python 3 is required." >&2; exit 1; }

HTTP_PORT="$(python3 - <<'PY'
from pathlib import Path
port = "8080"
for line in Path(".env").read_text().splitlines():
    if line.startswith("TRUST_OS_HTTP_PORT="):
        port = line.split("=", 1)[1].strip()
print(port)
PY
)"
python3 scripts/backup.py \
  --env-file .env \
  --url "http://127.0.0.1:${HTTP_PORT}/api/admin/backup"
