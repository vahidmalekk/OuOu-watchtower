# Contributing

Read [`CLAUDE.md`](CLAUDE.md) first: it holds the engineering rules every change must follow
(scope is a hard boundary, no shell, tool output is untrusted, a failed run is not evidence of
absence). [`ARCHITECTURE.md`](ARCHITECTURE.md) says where things live.

## What you need

Docker, and nothing else: the Go and Node toolchains run in containers through `scripts/dev.sh`.

```sh
scripts/dev.sh go build ./...        # compile
scripts/dev.sh go vet ./...
scripts/dev.sh gotest                # all Go tests, race detector on, against a throwaway PostgreSQL
scripts/dev.sh gotest ./internal/discovery/ -run Wildcard
scripts/dev.sh sqlc                  # after editing internal/store/queries/*.sql or a migration
scripts/dev.sh npm ci                # once, for the front end
scripts/dev.sh npm run typecheck
scripts/dev.sh npm run build
scripts/e2e.sh                       # browser tests in a throwaway stack with a closed lab (see below)
sh scripts/bench.sh my-change        # API measurements on synthetic data, appended to docs/benchmarks/results.md
```

- The Go tests create their own databases in a throwaway PostgreSQL container named after the
  checkout, so two checkouts on one host do not disturb each other.
- The pipeline tests replace the real tools with scripts that replay recorded output
  (`internal/testdb/faketools.go`). No test contacts a real target.
- `scripts/e2e.sh` builds its own images under the tag `e2e`. As of 2026-12-17 several of its
  assertions no longer match the interface; see `docs/TEST_REPORT.md` before relying on it.
- Do not run builds, the test suites and real scans at the same time on a small host.

## Changes

- One logical change per commit, with a message that says what was wrong and what is true now.
- A bug fix comes with a test that fails without it.
- SQL is hand-written and compiled by sqlc; migrations are numbered, forward-only files. A new
  migration must work on a database that already holds data.
- A scan step that writes to a table a scan compares with must be covered by the save and restore in
  `internal/scansnap` (a test fails when a column is missed).
- Adding a tool: [`docs/adapter-guide.md`](docs/adapter-guide.md). Look at what the pinned binary or
  the real service does before writing its adapter, and say in the adapter what you observed.
- Text from tools and scanned hosts is cleaned and cut with `tools.CleanText` before it is stored,
  and rendered as text, never as markup.
- Update the documents your change makes wrong, and record in `docs/PROGRESS.md` what was verified
  and what was not. Never state that something works unless it was run and observed.
- Dependencies are pinned; a new one needs a reason, and `THIRD_PARTY_LICENSES.md` must stay current.

## Licence

Apache-2.0. By contributing you agree that your contribution is under that licence.
