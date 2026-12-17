# v1.0 hardening: progress log

Resume from here after an interruption. Started 2026-12-17 08:45 UTC.

## Rules (owner, 2026-12-17)

- Work only in `/opt/watchtower-v1` (a clean clone of the review branch), branch
  `release/v1.0-hardening`. `/opt/watchtower` (live) and `/opt/watchtower-review` are not touched.
- Local commits only. No push, merge or deploy. No new features.
- Disposable test environments and synthetic data. No real scans, credentials or notifications.
- Heavy runs only when no scan is running on the host (the live installation shares it).
- For every defect: reproduce, failing test first, smallest clean fix, verify, document, keep the
  evidence. Raw output goes to `tmp/evidence/` (`red/` before a fix, `green/` after); it is not
  committed and is packed into the final review archive.

## Inputs

- The independent review of 17 December 2026: five release blockers and corrections to the test
  and performance reports. It worked from the archive of commit `8fd5b86`.
- The 213 findings of the eight reviewers (`reports/reviewer-reports/` in that archive).

## Done (first session, closed 2026-12-17)

| Commit | What | Evidence |
|---|---|---|
| `d01b268` | Blockers 1 and 2: lost or incomplete saved state fails the scan and resets the starting point; state that cannot be saved stops the scan before it starts; a refused restore changes nothing and is retried; saved state is durable (migration 0023); sources and relationships restored; closures and triage carried over a restart; cancel of a requeued scan restores; scheduler-failed scan leaves an alert | `red/01..03`, `green/01` |
| `87e6d96` | Blocker 5 (CSV export), blocker 3 (strict upgrade test), executable bits | `red/04`, `green/04`, `green/05` |
| `2109e96` | Recovery second pass: ownership by attempt, advisory lock, scheduler fallback, cancel survives a lost worker, pre-upgrade hand-back, bounded Finalize | `red/06`, `green/06` |
| `5a23ec2` | Executable bits restored (dropped by mistake in `2109e96`) | `git ls-files -s scripts` |
| `f0ed887` | Scope: httpx/Nuclei deny excluded and internal addresses; only hosts resolved in this scan are probed; excluded name servers unused; brute force skips excluded names; no guessing after a failed wildcard check | `red/07`, `red/08`, `green/07`, `green/08`, `tools/httpx-nuclei-help.txt` |
| `5c9d515` | Findings resolved only by checks that could have found them; hosts that just stopped answering skipped | `red/09`, `green/09` |
| `d269d5d` | Incomplete DNS answers keep stored addresses; address-change wording; verification after records; events written although the scan stops; test database 1 GB | `red/10`, `green/10` |
| `48365ce` | Panic recovery in scans, step goroutines and worker loops; reserved ranges in the outbound policy | `red/11`, `red/12`, `green/11`, `green/12` |

| `71c5525` | Final P0 review finding C-1: migration 0023 invalidates states saved before it | `red/14`, `green/14` |

Final checks of the session are in `tmp/evidence/final/` and summarised in
`docs/REMAINING_FINDINGS.md`.

## The re-check of all 213 findings

Eight reviewers re-read every finding of the first review against snapshot `tmp/snap-d01b268`
(commit `d01b268`). Their full reports, one row per finding with file and line, are in
`tmp/reassessment/01..08-*.md` (not committed; they go into the final archive). Counts as reported:

| Area | Findings | Fixed | Partly | Open | Not a defect | New problems |
|---|---|---|---|---|---|---|
| 01 Restart recovery | 21 | 9 | 7 | 5 | 0 | 9 |
| 02 Database | 37 | 2 | 4 | 29 | 2 | 8 |
| 03 API, authentication | 27 | 1 | 4 | 21 | 1 | 6 |
| 04 Worker, notifications, AI | 26 | 3 | 5 | 18 | 0 | 5 |
| 05 Scan pipeline | 32 | 3 | 8 | 21 | 0 | 7 |
| 06 Front end | 38 | 1 | 1 | 36 | 0 | 4 (+20 stale browser-test rows) |
| 08 Deployment | 32 | 2 | 10 | 20 | 0 | 12 |
| 07 Documentation | 439 statements | 195 | — | 196 stale | 48 n/a | 108 further |

These counts are the reviewers' own and are stricter than the first review's table (which counted
38 fixed): several items called fixed there are "partly" here, because a cancel or time-out path
remained, or a test was missing.

## Work queue, in order (tick off here)

1. [x] Recovery second pass (N1, N2, N4-N6 of report 01; W-17, W-18 of report 04; DB-07).
   [x] Part of 2-4 done in this session (see the table above); what is left is in docs/REMAINING_FINDINGS.md.
2. [ ] Scope safety in the pipeline: PL-04 + N1 (httpx deny list always, excluded ranges in it,
       Nuclei redirect and local-network options: verify flags on the pinned binaries), PL-03
       (addresses confirmed in this scan), N2 (name servers in excluded ranges), PL-05 brute force,
       PL-02/N3 (authoritative-answer check), N4 (failed wildcard check stops guessing), N5.
3. [ ] Pipeline evidence and small correctness: PL-06, PL-08..PL-11, PL-13, PL-16, PL-18, PL-19,
       PL-21..PL-32, F6, F7, F13, F17, F19, F12.
4. [ ] Worker: W-06 (panic recovery), W-07, W-08, W-09, W-12, W-13, W-14, W-19, W-22, W-24, new 3-5.
5. [ ] API: F-04 (lockout + unlock), F-03 (request deadline, 57014 -> 503), F-07, F-08, F-10, F-11,
       F-14, F-16..F-24, F-27 (owner decision: implement admin-only raise? record), new 3, 5, 6.
6. [ ] Blocker 4: per-service secrets (report 08 part 2), backup script fixes, restore drill on a
       disposable stack (report 08 part 3), worker health check, compose items D-05..D-32.
7. [ ] Database performance: session settings (SQL-1), list/count rewrites (SQL-2, 5), dashboard
       (SQL-3), project list (SQL-4), alerts index (SQL-6), delivery claim (SQL-8), FK indexes
       (SQL-9), DNS records once per scan (SQL-10), retention (DB-40). Benchmark first corrected
       (finding mix, production session settings, repeated runs, row-count checks).
8. [ ] Front end: F-02..F-38, N-1..N-4, then the browser suite (20 stale rows), eslint.
9. [ ] Test reporting: per-test JSON, skips listed separately; CI workflow fixes (report 08 part 4).
10. [ ] Documents: the 196 stale statements and 108 further ones (report 07), migration 0023.
11. [ ] Independent second review of the whole diff; fix what it finds; full suite again.
12. [ ] Final archive with a status for each of the 213 findings.

## Blocked or deferred

- `chmod` is not permitted in this session. The executable bit of `scripts/backup.sh`, `bench.sh` and
  `validate-upgrade.sh` is set in the index only (`git update-index --chmod=+x`); the working-tree
  copies stay 644. **Stage with `git add -A -- . ':!scripts/*.sh'`**, or the mode is reverted again
  (it happened once, in 2109e96, and was put back in the next commit).

(none yet)
