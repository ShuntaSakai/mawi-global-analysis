#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
case ${1:-} in
  mawi|caida) ;;
  *) echo "Usage: bash scripts/rerun-web12.sh mawi|caida [--with-byte [--rebuild METHOD]...] [--check-only|--resume]" >&2; exit 2 ;;
esac
mkdir -p logs
suffix=""
for arg in "$@"; do
  if [[ $arg == --with-byte ]]; then suffix="-byte"; fi
done
log="logs/web12-$1$suffix.log"
echo "Log: $log"
(
  flock -n 9 || { echo "Another web12 process is running for $1"; exit 1; }
  uv run python -u scripts/rerun_web12.py "$@"
) 9>>"logs/web12-$1.lock" 2>&1 | tee -a "$log"
