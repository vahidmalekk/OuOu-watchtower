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

## Done

| Commit | What | Evidence |
|---|---|---|
| `d01b268` | Blockers 1 and 2: lost or incomplete saved state fails the scan and resets the starting point; state that cannot be saved stops the scan before it starts; a refused restore changes nothing and is retried; saved state is durable (migration 0023); sources and relationships restored; closures and triage carried over a restart; cancel of a requeued scan restores; scheduler-failed scan leaves an alert | `tmp/evidence/red/01..03`, `green/01` |

## Next, in order

1. Blocker 3: the upgrade checker must fail on any unexpected result; whole-row comparison; real
   migration path 19 → latest; negative test of the checker.
2. Blocker 5: CSV export must not look complete when it is not.
3. Blocker 4: executable bits; backup and restore drill on a disposable stack; per-service secrets.
4. Test reporting: per-test JSON, skips listed; benchmark dataset and method corrected; API measured
   with production session settings.
5. All 213 findings reassessed one by one (reviewers run against snapshot `tmp/snap-d01b268`), then
   fixed in priority order.
6. Browser suite, CI checks, documents, second independent review of the whole diff, final suite,
   final archive.

## Blocked or deferred

(none yet)
