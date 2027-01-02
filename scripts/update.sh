#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

./scripts/backup.sh
if git -C "$ROOT_DIR" rev-parse --show-toplevel >/dev/null 2>&1 \
  && [[ "$(git -C "$ROOT_DIR" rev-parse --show-toplevel)" == "$ROOT_DIR" ]]; then
  git -C "$ROOT_DIR" pull --ff-only
else
  python3 "$ROOT_DIR/scripts/update.py" \
    --root "$ROOT_DIR" \
    --url "https://dipeshmishra1.github.io/trust-os/downloads/trust-os-source.zip"
fi

if docker compose ps --services --filter status=running | grep -qx proxy; then
  docker compose --profile public build
  docker compose --profile public up -d
else
  docker compose build
  docker compose up -d
fi
echo "TRUST OS updated. Data volumes were preserved."
