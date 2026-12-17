# Testing, accessibility and performance strategy

> **Status (2026-12-17).** This is the strategy as planned at the start; `docs/TEST_REPORT.md` says
> what is actually tested and what the last runs showed. Differences from the plan: there are no
> front-end unit tests (no Vitest), no linters or dependency scanners are configured (no ESLint,
> gosec, Trivy; govulncheck could not reach its database from the development host), the Go
> integration tests use a throwaway PostgreSQL container started by `scripts/dev.sh` (not
> testcontainers), API tests are hand-written with a role matrix, the browser tests run the real
> tools against a closed lab (`scripts/e2e.sh`, `tests/lab`), there is no deployment job in CI, and
> the benchmark lives in `internal/api/bench_test.go` and `scripts/bench.sh` with results in
> `docs/benchmarks/`. The remarks about a shared development host no longer apply.

## Test layers

| Layer | Tooling | Scope |
|---|---|---|
| Unit | Go `testing`, Vitest | Canonicalisation, scope decisions, schedule calculation, parsers, change-detection rules, crypto envelope, components |
| Integration | `testcontainers-go` with real PostgreSQL | Migrations (empty → head, previous release → head), queue claim/lease/recovery, upserts and idempotency, outbox, retention |
| Adapter | Golden fixtures of recorded tool output + a fake tool binary | Parsing, malformed/truncated/duplicate/oversized output, crash, timeout, non-zero exit, rate-limit signals |
| API | Generated-client tests against a running API | Every endpoint: happy path, validation errors, authentication, each role |
| Concurrency | Many goroutine/process workers on one queue, `-race` | No double claim, lease expiry recovery, overlap prevention, shutdown hand-back |
| Security | Unit + API tests, `gosec`, `govulncheck`, Trivy | Injection payload corpus through targets and tool output, SSRF destinations, authorization matrix, secret redaction, header checks |
| End-to-end | Playwright against the Compose stack with fake tools | Setup, login, wizard, manual scan with live progress, asset explorer, notification to a local sink |
| Accessibility | `@axe-core/playwright`, `eslint-plugin-jsx-a11y`, manual scripts | See below |
| Deployment | CI job: `docker compose up`, wait for health, smoke test, restart, re-check | Also `docker buildx` for amd64 and arm64 |

Discovery tests never touch real third-party targets: fixtures, fake tool binaries and a local DNS
server with a test zone. Any live check uses domains the owner names explicitly.

Failure scenarios with dedicated tests: malformed output, duplicate assets, missing fields, tool crash,
tool timeout, provider rate limiting, invalid credentials, database disconnect mid-job, worker killed
mid-job, application restart with queued and running jobs, failed notification delivery, overlapping
schedules, disabled tools (some and all), incomplete scans.

## Accessibility strategy (target: WCAG 2.2 AA)

Automated checks find only a subset of issues, so conformance is never claimed from them alone.

1. **Design time:** tokens meet contrast minimums (1.4.3 text, 1.4.11 non-text); status triples of
   colour + icon + label (1.4.1); target sizes ≥ 24 px (2.5.8); focus ring specification (2.4.7, 2.4.11
   focus not obscured, 2.4.13 as a goal).
2. **Build time:** `jsx-a11y` lint; component tests assert accessible names, roles and keyboard
   behaviour for every design-system primitive.
3. **CI:** axe run on every route in both themes and in key states (empty, error, dialog open, wizard
   step with errors). New violations fail the build.
4. **Manual, per phase, recorded in `docs/accessibility/`:**
   - Keyboard-only walk-through of each flow added in the phase: order, visibility, traps, skip link,
     dialogs (focus in, trap, Escape, focus restored), tables, menus.
   - Zoom 200 % and 400 % / 320 px reflow (1.4.10), text-spacing override (1.4.12).
   - `prefers-reduced-motion`, forced-colours mode.
   - Forms: labels, instructions, error identification and suggestion (3.3.1–3.3.3), no redundant entry
     in the wizard (3.3.7), accessible authentication — paste and password managers allowed, no
     cognitive test (3.3.8).
   - Dynamic content: scan progress and toasts announced through live regions without flooding (4.1.3).
   - Charts: text summary and table alternative (1.1.1).
5. **Issue format:** barrier description, severity, WCAG criterion, fix, verification evidence.

**What cannot be assessed from this environment:** real screen-reader behaviour (NVDA, JAWS, VoiceOver,
TalkBack), speech input, switch access, and testing with disabled users. The development host is a
headless server; these need a person with the relevant software. Automated accessibility-tree
inspection will be used as a partial substitute and reported as exactly that.

## Performance strategy

Principles: measure before optimising; report hardware with every number; synthetic data only.

**Harness** (`test/bench/`): a generator that creates projects/assets/observations of a chosen size, and
a configurable fake tool that emits N findings at a chosen rate, duplicate ratio and malformed ratio.

| Benchmark | Workloads | Measured |
|---|---|---|
| Ingestion pipeline | 1 k / 10 k / 100 k / 1 M findings; 0–90 % duplicates | findings/s, peak RSS, database time, p95 batch latency |
| Queue | 1–8 worker processes, 10 k short jobs | claims/s, double-claim count (must be 0), latency queued→running |
| Change detection | inventories of 10 k / 100 k / 1 M assets, 1 % churn | time per run, rows touched |
| API | asset list/search/filter at 100 k and 1 M assets | p50/p95/p99, query plans checked for sequential scans |
| Frontend | asset explorer with 100 k rows server-side | time to interactive, interaction latency, bundle size budget |
| Soak | 24 h of scheduled fake scans | memory growth, connection count, table/index growth |
| Recovery | kill worker / restart database mid-run | time to recover, lost or duplicated work (must be 0) |

Results go in `docs/benchmarks/` with date, commit, hardware and configuration. The development host
(2 vCPU, 3.8 GiB, shared with eBPF security sensors) gives a lower bound, not a representative figure;
that caveat accompanies every published result. Memory ceilings are asserted in tests for streaming
paths (a 1 M-finding run must stay under a fixed RSS budget).
