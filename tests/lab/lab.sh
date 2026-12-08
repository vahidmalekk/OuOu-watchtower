#!/bin/sh
# Watchtower test laboratory control script. Run on the lab host, from this directory.
#
#   ./lab.sh up [env...]      start the core (DNS, gateway) and the named environments
#   ./lab.sh down [env...|all]  stop the named environments, or everything
#   ./lab.sh status           what is running, memory in use, firewall state
#   ./lab.sh zone initial|changed   switch the DNS zone (new host, removed host, moved address)
#   ./lab.sh envs             list the environments
#   ./lab.sh firewall apply|check|remove
#   ./lab.sh matrix [--skip-full]   run the pipeline against the lab and write MATRIX.md
#   ./lab.sh watchtower up|down|logs <svc>   a test copy of Watchtower whose worker is attached to the lab
#
# Environments: clean exposed redis flink httpd grafana thinkphp
set -eu
DIR=$(cd "$(dirname "$0")" && pwd)
cd "$DIR"
[ -f lab.env ] || { echo "missing lab.env (copy lab.env.example and edit it)" >&2; exit 2; }
. ./lab.env
ENVS="clean exposed redis flink httpd grafana thinkphp"
dc() { docker compose --env-file lab.env "$@"; }
render() { # $1 = initial|changed
  mkdir -p dns/zones
  cp "dns/vulnlab.test.zone.$1.tmpl" dns/zones/vulnlab.test.zone
  cp dns/wildlab.test.zone.tmpl dns/zones/wildlab.test.zone
}
known() { for e in $ENVS; do [ "$e" = "$1" ] && return 0; done; echo "unknown environment: $1 (known: $ENVS)" >&2; exit 2; }
cmd=${1:-}; [ $# -gt 0 ] && shift
case "$cmd" in
  firewall) ./firewall.sh "${1:-check}" ;;
  up)
    # The firewall comes first. Nothing vulnerable is started without it.
    ./firewall.sh apply
    ./firewall.sh check || { echo "the firewall is not in place; refusing to start the lab" >&2; exit 1; }
    [ -f dns/zones/vulnlab.test.zone ] || render initial
    profiles="--profile core"
    for e in "$@"; do known "$e"; profiles="$profiles --profile $e"; done
    # shellcheck disable=SC2086
    dc $profiles up -d --build --wait ;;
  down)
    if [ $# -eq 0 ] || [ "${1:-}" = all ]; then
      all="--profile core"; for e in $ENVS; do all="$all --profile $e"; done
      # shellcheck disable=SC2086
      dc $all down --remove-orphans
    else
      for e in "$@"; do known "$e"; dc --profile "$e" rm -sf "$e"; done
    fi ;;
  zone)
    case "${1:-}" in initial|changed) render "$1"; echo "zone: $1 (the DNS server re-reads it within a few seconds)" ;; *) echo "usage: lab.sh zone initial|changed" >&2; exit 2 ;; esac ;;
  status)
    if ./firewall.sh check; then echo "firewall: in place (allowed from outside: ${ALLOW_FROM:-nobody})"; else echo "firewall: NOT in place"; fi
    docker ps --filter label=com.docker.compose.project=watchtower-lab --format 'table {{.Names}}\t{{.Status}}\t{{.Ports}}'
    docker stats --no-stream --format '{{.Name}} {{.MemUsage}}' $(docker ps -q --filter label=com.docker.compose.project=watchtower-lab) 2>/dev/null || true
    free -m | sed -n 2p ;;
  envs) echo "$ENVS" ;;
  matrix)
    # Runs the whole pipeline against the lab and writes MATRIX.md. Needs a freshly created test
    # Watchtower (./lab.sh watchtower down && ./lab.sh watchtower up).
    WT=${WATCHTOWER_DIR:-$DIR/watchtower}
    TOKEN=$(docker compose -p watchtower-labtest --project-directory "$WT" -f "$WT/docker-compose.yml" -f "$DIR/watchtower.override.yml" logs api 2>/dev/null | sed -n 's/.*"one_time_setup_code":"\([a-f0-9]*\)".*/\1/p' | head -1)
    render initial
    SETUP_TOKEN="$TOKEN" python3 "$DIR/run_matrix.py" "$@" ;;
  watchtower)
    # A throwaway copy of Watchtower for testing against the lab. It needs Watchtower's
    # docker-compose.yml in $WATCHTOWER_DIR and its three images already loaded on this host.
    WT=${WATCHTOWER_DIR:-$DIR/watchtower}
    [ -f "$WT/docker-compose.yml" ] || { echo "no docker-compose.yml in $WT (set WATCHTOWER_DIR)" >&2; exit 2; }
    wt() { WATCHTOWER_PORT=${WATCHTOWER_TEST_PORT:-8080} WATCHTOWER_BIND_ADDRESS=127.0.0.1 \
      docker compose -p watchtower-labtest --project-directory "$WT" -f "$WT/docker-compose.yml" -f "$DIR/watchtower.override.yml" "$@"; }
    sub=${1:-}; [ $# -gt 0 ] && shift
    case "$sub" in
      up) ./firewall.sh check || { echo "start the lab first (./lab.sh up)" >&2; exit 1; }
          wt up -d --no-build --wait ;;
      down) wt down -v --remove-orphans ;;
      logs) wt logs --no-log-prefix "$@" ;;
      ps) wt ps ;;
      *) echo "usage: lab.sh watchtower up|down|ps|logs <service>" >&2; exit 2 ;;
    esac ;;
  *) sed -n '2,12p' "$0"; exit 2 ;;
esac
