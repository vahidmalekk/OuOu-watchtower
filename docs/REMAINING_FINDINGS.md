# Remaining findings after the first v1.0 hardening session (2026-12-17)

Branch `release/v1.0-hardening`. This lists what is **not** done, for the next session. What was
fixed is in `docs/V1_PROGRESS.md` and `CHANGELOG.md`. The full per-finding reports (213 findings,
one row each with file and line) are the eight re-check reports shipped in the review archive
(`reassessment/`); IDs below refer to them (F = recovery, DB = database, F-nn = API, W = worker,
PL = pipeline, FE = front end, D = deployment, N = new problem found in the re-check).

## P0: open or unverified

| Item | Status | Why it is not closed |
|---|---|---|
| **Backup and restore have never been demonstrated** (independent review, blocker 4) | **Unverified** | `scripts/backup.sh` and the procedure in `docs/operations.md` were written but never run. Report 08 lists 23 places where a restore at 3 a.m. would fail or is ambiguous (among them: the drill function falls back to the production project name when a variable is unset and would delete its volumes; the restore always targets the named secrets volume). A restore drill needs a disposable Compose stack built on the host that also runs the live installation; it was not started in this session. Until a restore has been done once, there is no proven backup. |

The final independent review of this session's diff (`final-review.md` in the archive) found one
P0, C-1: a scan state saved by a database at version 20-22 would, after migration 0023, wipe every
source and relationship of its project when restored. It is fixed in migration 0023 and covered by
a test (`internal/migrate/upgrade_snapshot_test.go`). No other code defect classed as P0 is known to
remain.

Lower-priority notes from that review, for the next session:
- A saved closure could attach to two alerts with identical summaries in one scan (unconfirmed, low).
- If saving the state fails and storing the failed result also fails, the next run finds its own
  failure event and is marked lost, which resets the starting point (P1 at most).
- Only hosts resolved in the current scan are probed; with more names than `max_hosts_per_scan`
  (default 20,000), resolution always takes the same first names, so verified hosts beyond that are
  no longer probed (P1, same root cause as DB-29).

## P1

| ID | Area | Problem | Next step |
|---|---|---|---|
| D-07 / F-02 | Deployment | The worker and every tool it starts can read the database owner's password (one secrets volume everywhere) | Per-service secret volumes; design in report 08, part 2 |
| F-04 | API | Anyone who knows the admin e-mail can keep the account locked; no reset path | Unlock subcommand and admin action; limiter keyed by account and address |
| PL-02 / N3 | Pipeline | TLD brute force trusts a name-server set the other domain's owner controls | Ask the entered domain's name servers whether they are authoritative for the found domain; or hold found domains until a person confirms (owner decision) |
| DB-03, N-3 | Database | Deleting a large project, and restoring a large interrupted baseline, run unindexed cascades (and project delete hits the 25 s statement timeout) | Foreign-key indexes (SQL-9 in report 02); delete in the background |
| DB-29 / PL-18 | Pipeline | Hosts beyond the per-scan limit are never resolved or probed (fixed alphabetical order) | Rotate or order by last check |
| e2e, D-15 | Tests | Browser suite stale (20 rows in report 06); CI never run | Fix assertions, F-06; run CI once |

## P2

- Recovery: F4 (no notification for a scan the scheduler gave up), F12 (port-set change floods alerts), F17 (TLD target, note and audit not in one transaction), N-1 timing, N-5 snapshot churn.
- Worker: W-07 (send twice after a crash; mark delivered is not retried), W-08 and W-09 (tests written and kept aside in `unfinished-W08-W09-tests.diff`: a keyless worker spends attempts; a shutdown during a send spends one), W-02 (no "send again"), W-10, W-14 (no WaitDelay; worker without `init: true`), worker health check (D-13).
- API: F-03 (request deadline; 57014 as 503), F-07 (token creation without password; password change keeps tokens), F-10 (audit after the change, outside the transaction), F-27 (operators can raise a project to vulnerability checks: owner decision).
- Pipeline: PL-09, PL-10, PL-11 (wildcard and third-party alias evidence), PL-14, PL-16, PL-22 (one scope gate), PL-31 (NUL bytes in JSON columns), N6.
- Database and performance: DB-20 (DNS records per host), DB-21..DB-28 (dashboard, lists, counts, search, alerts, tool stats, report), DB-22 (delivery claim), DB-40 (no retention). The benchmark must first be corrected: all findings in its data are informational and resolved; heap figures are cumulative allocations, not peak; it uses a plain pool instead of the API session settings; one run per configuration.
- Front end: FE-02 (stale project form overwrites), FE-03, FE-04 (scan change list cut at 100), N-1 (include-subdomains box is one-way).

## P3 and P4

About 150 smaller items in the eight reports: messages, limits, validation, logging, front-end
consistency, documentation (196 stale statements and 108 further ones in report 07, including the
description of migration 0023 and `scans.recovery`), Compose hardening (D-05, D-08, D-11, D-16..D-32).

## Known limits of the verification in this session

- All tests use replayed tool output and synthetic data; no real scan was run on this branch.
- The browser suite, the lab test, CI, the restore drill and `govulncheck` were not run.
- Subdomain Center answered HTTP 530 when asked once; its answer format is still unverified, and
  the source stays off by default.
- Three fixes have no failing test: F7 (verification order; needs a stop between two statements),
  the per-goroutine panic guard in scan steps (only the scan-level recovery is tested), and the
  lease renewal between Finalize retries.
