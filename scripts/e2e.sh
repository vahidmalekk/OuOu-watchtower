#!/bin/sh
# End-to-end test of the whole product in a throwaway stack (separate Compose project, port 28080):
#   1. builds the images, including the worker with the real Subfinder and dnsx
#   2. starts the stack plus a closed lab: an authoritative DNS server for made-up zones and an HTTP
#      endpoint that records notifications (deploy/lab). Nothing on the internet is scanned.
#   3. runs the browser tests: setup, sign-in, administration, discovery part 1 (first scan) and active
#      probing (HTTP, ports, technologies) of the lab's own web server
#   4. changes the lab zone, runs discovery part 2 (change detection and notifications)
#   5. removes the stack and its volumes
# Never touches the normal "watchtower-easm" project or its data.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
PROJECT=watchtower-easm-e2e
PORT=${E2E_PORT:-28080}
SINK_PORT=${E2E_SINK_PORT:-28081}
PW_IMAGE=mcr.microsoft.com/playwright:v1.65.2-noble
ZONES=deploy/lab/zones
export WATCHTOWER_PORT=$PORT WATCHTOWER_BIND_ADDRESS=127.0.0.1 E2E_SINK_PORT=$SINK_PORT
# The test stack builds its own images. Their tag must differ from the one a normal installation on
# the same host uses ("dev" unless WATCHTOWER_VERSION is set): with the same tag, this build would
# replace the images of that installation, and its next "docker compose up -d" would start them.
export WATCHTOWER_VERSION="${E2E_VERSION:-e2e}"
# The tests talk plain HTTP on loopback; HTTPS is off and its port moved away from a running stack's.
export WATCHTOWER_TLS=off WATCHTOWER_TLS_PORT=$((PORT + 363))
dc() { docker compose -p "$PROJECT" -f docker-compose.yml -f deploy/lab/docker-compose.lab.yml "$@"; }
cleanup() { dc down -v --remove-orphans >/dev/null 2>&1 || true; cp "$ZONES/acme-lab.test.zone.initial" "$ZONES/acme-lab.test.zone"; }
trap cleanup EXIT
cleanup
dc up -d --build --wait
TOKEN=$(dc logs api 2>/dev/null | sed -n 's/.*"one_time_setup_code":"\([a-f0-9]*\)".*/\1/p' | head -1)
[ -n "$TOKEN" ] || { echo "could not read the setup code from the API log" >&2; exit 1; }
rm -rf web/e2e/screenshots web/e2e/.results
pw() {
  docker run --rm --network host --ipc=host --cpus="${DEV_CPUS:-1.5}" --memory="${DEV_MEMORY:-1800m}" \
    -v "$ROOT/web":/web -w /web -e CI=1 -e SETUP_TOKEN="$TOKEN" -e BASE_URL="http://127.0.0.1:$PORT" \
    -e SINK_URL="http://127.0.0.1:$SINK_PORT" "$PW_IMAGE" npx playwright test "$@"
}
echo "== part 1: platform, configuration and the first scan =="
pw app.spec.ts discovery-1.spec.ts discovery-probe.spec.ts telegram-subscribers.spec.ts
echo "== changing the lab DNS zone (new host, moved address, removed host) =="
cp "$ZONES/acme-lab.test.zone.changed" "$ZONES/acme-lab.test.zone"
sleep 8 # CoreDNS re-reads the zone every 2 s when its serial changes
echo "== part 2: change detection and notifications =="
pw discovery-2.spec.ts
if [ "${E2E_VULN:-1}" = 1 ]; then
  echo "== part 3: vulnerability checks with the real Nuclei (downloads the templates; set E2E_VULN=0 to skip) =="
  pw discovery-vuln.spec.ts
fi
echo "== worker log check: no secrets =="
if dc logs worker 2>/dev/null | grep -aE "mattermost-lab-secret|LABlabLAB|LAB-FAKE-SHODAN" >/dev/null; then
  echo "a secret appeared in the worker log" >&2; exit 1
fi
echo "ok: no secret in the worker log"
