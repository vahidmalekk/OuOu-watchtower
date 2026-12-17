#!/bin/sh
# Development helper: runs toolchains in containers so the host needs only Docker.
# Usage: scripts/dev.sh go <args> | sqlc | gotest [args] | npm <args>
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
GO_IMAGE=golang:1.27.4
NODE_IMAGE=node:24-alpine
SQLC_IMAGE=sqlc/sqlc:${SQLC_VERSION:-1.31.1}
PG_IMAGE=postgres:18.7-alpine
# The Go module proxy: taken from the environment or from .env (WATCHTOWER_GOPROXY), for hosts that
# cannot reach proxy.golang.org.
if [ -z "${WATCHTOWER_GOPROXY:-}" ] && [ -f "$ROOT/.env" ]; then
  WATCHTOWER_GOPROXY=$(sed -n 's/^WATCHTOWER_GOPROXY=//p' "$ROOT/.env" | tail -1)
fi
GOPROXY_ENV="-e GOPROXY=${WATCHTOWER_GOPROXY:-https://proxy.golang.org,direct}"
LIMITS="--cpus=${DEV_CPUS:-1.5} --memory=${DEV_MEMORY:-1800m}"
cmd=$1; shift
case "$cmd" in
  go)
    docker run --rm $LIMITS -v "$ROOT":/src -w /src -v watchtower-easm-gomod:/go/pkg/mod \
      -v watchtower-easm-gocache:/root/.cache/go-build -e CGO_ENABLED="${CGO_ENABLED:-0}" $GOPROXY_ENV "$GO_IMAGE" go "$@" ;;
  sqlc)
    docker run --rm $LIMITS -v "$ROOT":/src -w /src "$SQLC_IMAGE" generate ;;
  gotest)
    # The throwaway database and its network are named after this checkout, so that test runs in
    # two checkouts (or by two people on one host) do not remove each other's database.
    # WATCHTOWER_TEST_ID overrides the suffix, for two runs at once in the same checkout.
    ID=${WATCHTOWER_TEST_ID:-$(printf %s "$ROOT" | cksum | cut -d' ' -f1)}
    NET=watchtower-easm-test-$ID; PG=watchtower-easm-test-pg-$ID
    docker network create "$NET" >/dev/null 2>&1 || true
    docker rm -f "$PG" >/dev/null 2>&1 || true
    # DEV_PG_MEMORY and DEV_PG_ARGS: a larger database (scripts/bench.sh), and extra server options.
    # The data stays in memory either way and is gone when the run ends. 384 MB was too little once
    # the export tests (50,001 rows) ran beside the discovery tests: the kernel killed a PostgreSQL
    # process for memory and every test after it failed to connect (17 December 2026).
    # shellcheck disable=SC2086
    docker run -d --rm --name "$PG" --network "$NET" --memory="${DEV_PG_MEMORY:-1g}" -e POSTGRES_PASSWORD=testowner \
      -e POSTGRES_USER=wt_owner -e POSTGRES_DB=postgres --tmpfs /var/lib/postgresql "$PG_IMAGE" ${DEV_PG_ARGS:-} >/dev/null
    trap 'docker rm -f "$PG" >/dev/null 2>&1; docker network rm "$NET" >/dev/null 2>&1' EXIT
    i=0; until docker exec "$PG" pg_isready -U wt_owner >/dev/null 2>&1; do i=$((i+1)); [ $i -gt 60 ] && exit 1; sleep 1; done
    sleep 2
    docker run --rm $LIMITS --network "$NET" -v "$ROOT":/src -w /src -v watchtower-easm-gomod:/go/pkg/mod \
      -v watchtower-easm-gocache-race:/root/.cache/go-build -e CGO_ENABLED=1 $GOPROXY_ENV \
      -e WATCHTOWER_TEST_DATABASE_URL="postgres://wt_owner:testowner@$PG:5432/postgres?sslmode=disable" \
      -e WATCHTOWER_BENCH_SIZES -e WATCHTOWER_BENCH_LABEL -e WATCHTOWER_BENCH_OUT \
      "$GO_IMAGE" go test ${GOTEST_FLAGS:--race -count=1} "${@:-./...}" ;;
  npm)
    docker run --rm $LIMITS -v "$ROOT/web":/web -w /web -v watchtower-easm-npm:/root/.npm "$NODE_IMAGE" npm "$@" ;;
  *) echo "unknown command: $cmd" >&2; exit 2 ;;
esac
