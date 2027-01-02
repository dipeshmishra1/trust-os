#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT_DIR"

if [[ "${1:-}" == "--purge" ]]; then
  echo "This permanently deletes TRUST OS database, snapshots, and TLS certificates."
  read -r -p "Type DELETE to confirm: " confirmation
  [[ "$confirmation" == "DELETE" ]] || { echo "Cancelled."; exit 1; }
  docker compose --profile public down --volumes
  echo "Containers and persistent data volumes removed. Local .env and exports/ were kept."
else
  docker compose --profile public down
  echo "Containers stopped and removed. Database and snapshots are preserved."
  echo "To permanently remove data volumes, run: ./scripts/uninstall.sh --purge"
fi
