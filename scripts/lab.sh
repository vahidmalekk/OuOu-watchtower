#!/bin/sh
# Development aid: keep the closed lab stack running between test runs (scripts/e2e.sh always
# starts from scratch and tears down). Usage:
#   scripts/lab.sh up            start (or rebuild) the lab stack on port 28080
#   scripts/lab.sh test <files>  run Playwright specs against it
#   scripts/lab.sh zone initial|changed   switch the lab DNS zone
#   scripts/lab.sh logs <svc>    show a service's logs
#   scripts/lab.sh down          remove the stack and its volumes
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
PROJECT=watchtower-easm-e2e
PORT=${E2E_PORT:-28080}
SINK_PORT=${E2E_SINK_PORT:-28081}
PW_IMAGE=mcr.microsoft.com/playwright:v1.65.2-noble
ZONES=deploy/lab/zones
export WATCHTOWER_PORT=$PORT WATCHTOWER_BIND_ADDRESS=127.0.0.1 E2E_SINK_PORT=$SINK_PORT
# Own image tag, so that building the lab never replaces the images of a normal installation on the
# same host; and plain HTTP on loopback, with the HTTPS port moved away from that installation's.
export WATCHTOWER_VERSION="${E2E_VERSION:-e2e}"
export WATCHTOWER_TLS=off WATCHTOWER_TLS_PORT=$((PORT + 363))
dc() { docker compose -p "$PROJECT" -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml "$@"; }
cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  up)
    cp "$ZONES/acme-lab.test.zone.initial" "$ZONES/acme-lab.test.zone"
    dc up -d --build --wait ;;
  down)
    dc down -v --remove-orphans
    cp "$ZONES/acme-lab.test.zone.initial" "$ZONES/acme-lab.test.zone" ;;
  zone)
    cp "$ZONES/acme-lab.test.zone.$1" "$ZONES/acme-lab.test.zone"; sleep 6 ;;
  logs)
    dc logs --no-log-prefix "$@" ;;
  test)
    TOKEN=$(dc logs api 2>/dev/null | sed -n 's/.*"one_time_setup_code":"\([a-f0-9]*\)".*/\1/p' | head -1)
    docker run --rm --network host --ipc=host --cpus="${DEV_CPUS:-1.5}" --memory="${DEV_MEMORY:-1800m}" \
      -v "$ROOT/web":/web -w /web -e CI=1 -e SETUP_TOKEN="$TOKEN" -e BASE_URL="http://127.0.0.1:$PORT" \
      -e SINK_URL="http://127.0.0.1:$SINK_PORT" "$PW_IMAGE" npx playwright test "$@" ;;
  *) echo "usage: scripts/lab.sh up|down|test <files>|zone initial|changed|logs <service>" >&2; exit 2 ;;
esac
