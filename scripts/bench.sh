#!/bin/sh
# Measures the API on synthetic data and appends the result to docs/benchmarks/results.md.
#
#   scripts/bench.sh [label]            label names the run, for example "before" or "after-indexes"
#   WATCHTOWER_BENCH_SIZES=1000,10000,100000 scripts/bench.sh big
#
# It starts a throwaway PostgreSQL with more memory than the tests use and with pg_stat_statements
# loaded, so that the number of queries and the database time per request can be reported. Nothing
# outside that container is touched. 100,000 hosts need about 3 GB for the database container.
# Do not run it next to a scan or a build on a small host: the numbers would mean little.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
mkdir -p "$ROOT/docs/benchmarks"
export WATCHTOWER_BENCH_LABEL="${1:-run}"
export WATCHTOWER_BENCH_SIZES="${WATCHTOWER_BENCH_SIZES:-1000,10000}"
export WATCHTOWER_BENCH_OUT="/src/docs/benchmarks/results.md"
DEV_PG_MEMORY="${DEV_PG_MEMORY:-3g}" \
DEV_PG_ARGS="-c shared_preload_libraries=pg_stat_statements -c max_wal_size=4GB -c shared_buffers=512MB" \
GOTEST_FLAGS="-count=1 -tags bench -timeout 90m -v -run TestBenchAPI" \
  "$ROOT/scripts/dev.sh" gotest ./internal/api/
