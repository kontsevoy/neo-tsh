#!/usr/bin/env bash
# Thin wrapper around verify.py: verify.sh --adapter <path> [extra args...]
set -euo pipefail
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
exec python3 "$HERE/verify.py" "$@"
