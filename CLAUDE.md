# CLAUDE.md — Watchtower permanent project context

Watchtower is an open-source External Attack Surface Management (EASM) platform.
This file holds the rules every session must follow. Read `docs/PROGRESS.md` first to see where the project is.

## Where things are

| What | Where |
|---|---|
| Current status, what is done, what is next | `docs/PROGRESS.md` |
| Architecture | `ARCHITECTURE.md` |
| Running it: backup, restore, upgrade, logs | `docs/operations.md` |
| Database design | `docs/database.md` |
| Threat model | `docs/threat-model.md` |
| Frontend + design system | `docs/frontend.md` |
| Test, accessibility and performance strategy | `docs/testing-strategy.md` |
| How to use the product | `docs/user-guide.md` |
| How to add a tool | `docs/adapter-guide.md` |
| Roadmap and acceptance criteria | `ROADMAP.md` |
| Open decisions and questions for the owner | `docs/open-decisions.md` |
| Decision records | `docs/adr/` |

Development host: the repository lives at `/opt/watchtower` on the owner's server. Never touch anything
on a host outside `/opt/watchtower` and Watchtower's own containers, volumes and networks.

## Workflow rules

1. **Strategy (owner, 2026-12-07): discovery first.** Prioritise whatever makes the end-to-end discovery
   workflow complete and trustworthy over platform features in isolation. Work through `ROADMAP.md`
   milestones without asking for approval between steps. Ask only for: a genuinely blocking
   architectural decision, a destructive operation, a significant security risk, or a change outside
   `/opt/watchtower` and Watchtower's own Docker resources.
2. After each substantial piece of work: run the tests (`scripts/dev.sh gotest`, `scripts/e2e.sh`),
   review security and resource use, update the docs and `docs/PROGRESS.md`, and report what was built,
   the actual test results and what is still limited.
3. Never state that something works unless it was run and observed in this repository. No invented test
   results, benchmarks, tool capabilities or versions.
4. No destructive change (dropping data, deleting volumes, rewriting history, removing features) without
   explicit permission.
5. A significant architectural decision gets an ADR in `docs/adr/` before or with the code.
6. Unfinished functionality must be visibly marked (UI label, API `501`, doc note). No dead buttons.
7. Licence: Apache-2.0 (owner decision). Keep `THIRD_PARTY_LICENSES.md` current when dependencies change;
   review the licence of anything new before it is distributed in an image.
8. The repository is published on GitHub (owner decision, 2026-12-08). Commit or push only when the owner
   asks; never commit `.env`, secrets or backups.
9. Never modify, disable or bypass security tooling, firewall rules or anything else on the host.
   If a control blocks Watchtower, investigate and report; do not work around it.
10. Do not run builds, test suites and discovery jobs at the same time on the shared development host.
11. **No unauthorized scanning.** Automated tests use the closed lab in `deploy/lab` (made-up zones on
    documentation-only addresses). A scan of a real domain needs the owner to name that domain.
12. No mock or simulated discovery data in the product. Unit tests may replay output captured from the
    real tools (`internal/testdb/faketools.go`); the end-to-end test runs the real binaries.

## Engineering rules

- **Scope is a hard boundary.** Only explicitly authorized targets may be actively touched. A discovered
  asset never becomes an active-scan input by itself. Every active tool input is decided by `scope.Scope` (`ClassifyHost`, `ClassifyAddr`): in scope, not excluded by name, and not on an excluded or internal address.
  One exception, decided by the owner on 2026-12-16: the TLD brute force (`internal/discovery/tldsweep.go`),
  off unless a project ticks it, adds the domains it finds to that project as root-domain targets.
- **No shell.** External tools run through `os/exec` with an argument array built by the adapter from
  schema-validated configuration. No user string is ever interpolated into a command line.
- **Tool output is untrusted.** Parse it with strict, size-bounded parsers; store it as data; render it as
  text. Never as HTML, never into a log line unescaped.
- **Secrets.** Encrypted at rest (envelope encryption), never returned in full by the API, never logged,
  never placed in argv, never committed.
- **A failed, partial, cancelled, timed-out or rate-limited run is not evidence of absence.** Only an
  authoritative "no such name" from a tool run that completed counts toward marking an asset inactive,
  and a resolver that returns nothing at all is treated as a failure. Passive sources never count.
- **Adding a tool touches one package.** A descriptor with a settings schema, an invocation builder and
  a line parser in `internal/tools`, registered in `Registry()`; the pipeline step in
  `internal/discovery`. See `docs/adapter-guide.md`. Never add a free-form "extra arguments" setting.
- **Source attribution is never dropped** during deduplication.
- **Outbound network I/O happens only in worker processes**, never in the API process (ADR-0006).
- **No fake data** in any dashboard. Every number comes from a query.
- **Errors are handled or returned**, never ignored. Dropped observations are counted and reported.
- Layering: `scope`, `tools`, `secretbox`, `store` and `scansnap` import nothing that runs scans or
  serves requests; `discovery` builds on them and on `notify` and `ai`; `api`, `worker` and
  `scheduler` wire things together. Nothing imports `api`. No circular imports.
- New infrastructure (Redis, Kafka, ClickHouse, Kubernetes, …) requires a measured need and an ADR.
- Dependencies are pinned. Adding one needs a reason in the PR description.

## Conventions

- Go: standard layout under `cmd/` and `internal/`; `log/slog` JSON logging with the standard ID fields
  (`project_id`, `scan_id`, `worker_id`, `module_id`, `tool_id`, `delivery_id`, `channel_id`, `correlation_id`).
- SQL: hand-written, compiled with `sqlc` (`scripts/dev.sh sqlc`, then read the generated signatures
  before writing callers); migrations are forward-only numbered files in `migrations/`.
- Package map: see the table in `ARCHITECTURE.md` section 2 (21 packages under `internal/`).
- A scan that runs again starts from the state saved before its first run (`internal/scansnap`). A
  scan step that writes to a table a scan compares with must be covered by that save and restore;
  `TestRestoreBringsBackExactlyTheStateBeforeTheScan` fails when a column is missed.
- Text from tools and scanned hosts goes through `tools.CleanText` (or `truncate` in `discovery`)
  before it is stored: PostgreSQL refuses a NUL byte and half a character.
- IDs: UUIDv7 generated in the application. Timestamps: `timestamptz`, always UTC.
- API: `/api/v1`, OpenAPI 3.1 in `api/openapi.yaml` is the source of truth; errors are RFC 9457 problem
  documents; lists accept `offset` and return `total` (a `before` cursor also works).
- Frontend: design tokens only (no raw colour values in components); every interactive component is
  keyboard-operable and has an accessible name; status is never colour-only.
- Commits: Conventional Commits. Versioning: SemVer.
- Toolchains run in containers through `scripts/dev.sh` (`go`, `gotest`, `sqlc`, `npm`); browser and
  accessibility tests through `scripts/e2e.sh`. Review the screenshots it writes, not only the code.
- Docker identifiers: Compose project `watchtower-easm`, images `watchtower-easm/*`. Never use the bare
  name `watchtower` for an image or container (it collides with an unrelated, widely used tool).
- When uploading from macOS use `COPYFILE_DISABLE=1 tar …` so no `._*` files reach the server.
