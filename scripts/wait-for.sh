#!/usr/bin/env bash
# wait-for.sh <host:port> [-- <command...>]
# Polls the target until /health returns 200, then exec the given command.
set -euo pipefail

if [[ $# -lt 1 ]]; then
  echo "usage: $0 host:port [-- cmd args...]" >&2
  exit 2
fi

TARGET="$1"
shift

if [[ "${1:-}" != "--" ]]; then
  echo "expected '--' separator before command" >&2
  exit 2
fi
shift

HOST="${TARGET%%:*}"
PORT="${TARGET##*:}"
HEALTH_URL="http://${HOST}:${PORT}/health"

echo "wait-for: probing ${HEALTH_URL}"
for i in $(seq 1 60); do
  if curl -fsS -m 2 -o /dev/null "${HEALTH_URL}"; then
    echo "wait-for: ${HEALTH_URL} is healthy (attempt $i)"
    exec "$@"
  fi
  sleep 1
done

echo "wait-for: timed out waiting for ${HEALTH_URL}" >&2
exit 1
