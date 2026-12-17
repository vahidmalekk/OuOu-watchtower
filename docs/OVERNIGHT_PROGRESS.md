# Overnight engineering review — progress log

Started 2026-12-16 23:00 UTC. This file is the place to resume from after an interruption: it says
what is done, what is running, and what comes next. It is updated as the work goes on.

## Ground rules (owner's approval of 2026-12-17, for this review only)

- Work happens in `/opt/watchtower-review` (a separate clone), branch `review/overnight-2026-12-17`.
  The live installation in `/opt/watchtower` is not touched, restarted or deployed to.
- Local commits only. Nothing is pushed, merged or deployed.
- Tests use throwaway databases, containers, volumes and networks. The live database is never used.
- Lightweight tests may run while scheduled scans run; builds, benchmarks and full integration runs
  wait until no scan is active. At least 8 GB of disk stays free.
- No real scans, no real notifications, no deletion of existing containers, volumes, images or data.
- Up to nine parallel reviewers, read-only; all changes are made in one place to avoid conflicts.

## State

| When (UTC) | What |
|---|---|
| 12-16 23:02 | Review clone created from `main` (6c72eb9). The unpushed false-positive fix (direct wildcard question for sub-zones) carried over as commit da4d6a1; the four files are byte-identical to the live working tree. |
| 12-16 23:10 | Eight read-only reviewers started on a local mirror: reliability/restart recovery, database, API and authentication, worker and outbound I/O, scan pipeline, front end, documentation, deployment. Reports go to the session scratch folder and are summarised here when they arrive. |
| 12-16 23:50 | **P0 restart recovery done** (commits below). Migration 0020 `scan_snapshots`, package `internal/scansnap`, hook `rewind` at the start of every run, drop at Finalize, restore when the scheduler gives a scan up. Tests in `internal/discovery/recover_test.go`: killed at each of 9 steps, killed twice on an unchanged project, shutdown hand-back, lost worker, lost snapshot, column coverage. With the hook switched off, the kill/hand-back/lost-worker tests fail (checked once). Also: lease renewal tolerates short database interruptions; saving a scan result is retried; a scan stopped while being prepared is cancelled/released, not failed; repeated address moves are reported. Full Go suite: 16 packages pass. |

## Plan, in priority order

1. P0 — restart recovery: a scan restarted in the middle must not produce false or missing change
   events; partial results must not replace the baseline. Root cause, fix, regression tests.
2. P0/P1 — data integrity findings from the database and pipeline reviews.
3. P1 — false "closed/opened" alerts for services that are briefly unreachable.
4. P1 — confirmed correctness, concurrency and authorization findings.
5. P2 — performance: benchmark harness with synthetic data (1k/10k/100k), baselines, fixes, re-measure.
6. P3 — front end, observability, deployment, scripts, CI.
7. P4 — documentation rewrite (ARCHITECTURE, database, README limits, operations docs), final reports.
8. Second review cycle over the whole diff; full test suite again.

## Findings and fixes

The final tables are in `docs/FULL_ENGINEERING_REVIEW.md` (issues, coverage, documents),
`docs/TEST_REPORT.md`, `docs/PERFORMANCE_REPORT.md` and `docs/PRODUCTION_READINESS.md`.

State at 12-17 00:45 UTC:

- 17 commits of code and documents on top of `6c72eb9`, then the reports; the working tree is clean
  apart from `tmp/`.
- A waiter on the server (`tmp/bench-wait.log`) starts the large benchmark once no scan is running,
  and gives up at 06:30 UTC. Its numbers, if it ran, are in `tmp/bench-*.txt` or its log and are
  not yet in `docs/PERFORMANCE_REPORT.md`.
- 213 findings in code and deployment; 38 fixed in full, 9 in part; the rest listed as open.
- Full Go suite at the last code commit (`c018f88`): 17 packages, 206 tests, all pass. Type check
  and production build of the front end pass. Migrations 0020-0022 applied to a copy with data.
- Second pass over the changes done; what it found is in section 9 of the review.

## Blocked or skipped

- Pushing the false-positive fix to GitHub: refused by the session's permission check. The fix is
  commit da4d6a1 on this branch and runs on the live server from its working tree; it is not on
  GitHub.
- Benchmark at 10,000 and 100,000 hosts, the browser suite and the lab test: deferred, because a
  scan was running on the host during the whole review.
- `govulncheck`: the vulnerability database answered 403 from this host.
- Subdomain Center against the real service: the request was refused by the permission check.
- Writing files on the reviewer's own machine was refused; all edits were made in this checkout.

## What comes next

1. When no scan is running: `WATCHTOWER_BENCH_SIZES=1000,10000,100000 sh scripts/bench.sh baseline`,
   then the index work in `docs/PERFORMANCE_REPORT.md`, measured before and after.
2. The open P1 and P2 findings of the review, section 4.
3. The owner's decisions, section 10 of the review.

## Added by the owner during the review (12-17)

- **At the end: add subdomain.center as a subdomain source.** The owner's command:
  `curl -s "https://api.subdomain.center/?domain=$1" | jq -r '.[]'` (a JSON array of host names).
  To be built like the crt.sh adapter: a built-in tool that the worker queries directly.

## Reviewer reports

Seven of eight reviewers finished (the documentation reviewer was cut off by a usage limit). Their
reports are in `tmp/review/` of this checkout (not committed): 01-reliability, 02-database,
03-api-auth (condensed), 08-deploy. The worker (04), pipeline (05) and front end (06) reports came
back inline; their findings are listed below as they are worked on.

Headline findings to act on, in order:
1. Restart recovery (reliability F1-F4, database DB-01/02): snapshot + restore, in progress.
2. PL-01 (P1): an excluded address or range is still probed when an in-scope hostname resolves to it.
3. PL-02 (P1): TLD brute force accepts a domain that shares any one name server; too weak for shared
   DNS providers. Narrow fix without changing the owner's decision: full name-server set must match,
   and only roots a person entered count as "own".
4. Front end F-01 (P1): the project form's single "include subdomains" box overwrites every target.
5. Worker W-03: three failed lease renewals (12 s) cancel a scan whose lease is still valid.
6. Worker W-02: notification retries give up after 7.5 minutes.
7. W-04 / PL-07: byte-cut strings with NUL or split characters make finding inserts fail, and the
   finding is then auto-resolved.
8. API F-01: unbounded Prometheus method label, reachable without login.
9. Deploy D-01: e2e.sh/lab.sh rebuild the image tags the live stack uses. Until fixed, run them only
   with WATCHTOWER_VERSION=review.
