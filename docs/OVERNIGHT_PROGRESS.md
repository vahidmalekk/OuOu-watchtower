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

(filled in as the work proceeds — see `docs/FULL_ENGINEERING_REVIEW.md` for the final table)

## Blocked or skipped

- 12-16: pushing the false-positive fix to GitHub was blocked by the session's permission check twice.
  The fix is committed on the review branch (da4d6a1) and is running on the live server from its
  working tree; it is not on GitHub.
