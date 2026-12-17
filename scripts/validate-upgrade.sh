#!/bin/sh
# Checks that a database with data, at the schema version before the newest migrations, upgrades
# without losing or changing a row, and that the Down sections work. It runs the test
# TestUpgradeOfADatabaseWithDataKeepsEveryRow on a throwaway PostgreSQL (nothing else is touched)
# and exits with that test's result: any unexpected finding is a non-zero exit.
set -eu
cd "$(dirname "$0")/.."
GOTEST_FLAGS="-count=1 -v" exec scripts/dev.sh gotest ./internal/migrate/ -run TestUpgradeOfADatabaseWithDataKeepsEveryRow
