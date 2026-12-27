#!/usr/bin/env bash
# Stop the local cluster (and DB fixture) started by start-cluster.sh.
set -euo pipefail
RUN_DIR="${HARNESS_RUN_DIR:-${TMPDIR:-/tmp}/teleport-client-spec-harness}"
for pf in dbproxy.pid teleport.pid db.pid fakepg.pid; do
  if [[ -f "$RUN_DIR/$pf" ]]; then
    PID="$(cat "$RUN_DIR/$pf" 2>/dev/null || true)"
    if [[ -n "$PID" ]]; then
      kill "$PID" 2>/dev/null || true
      for _ in $(seq 1 20); do kill -0 "$PID" 2>/dev/null || break; sleep 0.1; done
      kill -9 "$PID" 2>/dev/null || true
    fi
  fi
done
if [[ "${1:-}" == "--clean" ]]; then rm -rf "$RUN_DIR"; fi
echo "stopped ${RUN_DIR}"
