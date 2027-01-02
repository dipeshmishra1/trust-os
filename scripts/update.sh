#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

./scripts/backup.sh
git pull --ff-only
docker compose build
docker compose up -d
echo "TRUST OS updated. Data volumes were preserved."
