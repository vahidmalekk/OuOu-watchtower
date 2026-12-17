# Test report, 17 December 2026

Everything below was run in `/opt/watchtower-review` on branch `review/overnight-2026-12-17`, at
commit `c018f88` (the last commit that changes code), with throwaway databases and containers.
Nothing was run against an installation.

## Results

| Test suite | Total | Passed | Failed | Skipped | Blocked | Duration |
|---|---|---|---|---|---|---|
| Go tests, all packages (`scripts/dev.sh gotest ./...`), unit and integration against a real PostgreSQL 18 | 206 test functions in 17 packages | 206 | 0 | 0 | 0 | 7 min 6 s of test time (discovery 257 s, API 74 s, worker 63 s) |
| `go vet ./...` | all packages | clean | 0 | — | — | under 1 min |
| Static analysis (`staticcheck`, latest) | all packages | no defect; style notes only (wording of error texts, two simplifications) | 0 | — | — | under 2 min. Run before the last three code commits, not after |
| Front-end type check (`tsc --noEmit`) | whole front end | clean | 0 | — | — | under 1 min |
| Front-end production build (`vite build`) | 1 | 1 | 0 | — | — | 4 s. One bundle of 751 kB (224 kB compressed); the build warns that it is not split |
| Upgrade of a database with data (migrations 0020–0022 applied to a version-19 database holding 6,000 hosts) | 9 checks | 9 | 0 | — | — | under 1 s for the three migrations |
| Benchmark at 1,000, 10,000 and 100,000 hosts | 2 runs (baseline; with five candidate indexes) | both ran | — | — | — | 7.5 min each, after the scan on the host had finished. Numbers in `PERFORMANCE_REPORT.md` |
| Browser tests (Playwright, `scripts/e2e.sh`) | 8 files | — | — | **not run** | — | Builds the whole stack. About 30 of its assertions are known to be stale |
| Lab test against deliberately vulnerable applications (`scripts/lab.sh`) | 1 | — | — | **not run** | — | Same |
| Dependency vulnerability check (`govulncheck`) | 1 | — | — | — | **1 blocked** | The vulnerability database answered 403 from this host |
| Front-end unit tests | 0 | — | — | — | — | There are none |
| CI workflow | 1 | — | — | **never run** | — | The workflow file exists; it has not run on GitHub |
| Backup script and restore procedure | 2 | — | — | **not run** | — | Syntax-checked only |
| Subdomain Center against the real service | 1 | — | — | — | **1 blocked** | The session's permission check refused the request; tested against a stand-in only |

No test was removed, weakened or skipped to make the suite pass. These existing tests were changed
because the behaviour they describe changed on purpose:

- `runner_test.go`: a port not found in one scan is no longer expected to be reported closed in that
  scan; the test now expects it after the configured number of scans.
- `recover_test.go`: one precondition records a miss count for a port.
- `tldsweep_test.go` and the API integration test: the stricter ownership rule and the tool count
  (17).

## Tests added in this review

| Area | Test | Shown to fail without the fix |
|---|---|---|
| Restart recovery | A scan interrupted at each of nine steps reports what an uninterrupted scan reports | **Yes** (restore switched off: all nine fail) |
| Restart recovery | A scan interrupted twice on an unchanged project reports no change | Yes |
| Restart recovery | A scan handed back at shutdown | Yes |
| Restart recovery | A scan given up after a lost worker leaves the state before it | Yes |
| Restart recovery | A lost snapshot fails the scan instead of comparing with partial results | Written with the fix |
| Restart recovery | Restore brings back removed rows and removes added ones | Written with the fix |
| Scan outcome | A scan stopped while it is prepared is not a failed scan | Written with the fix |
| Change events | An address that moves back and forth is reported each time | Not run without the fix |
| Change events | A port or site is reported gone only after repeated misses | Written with the fix; the old expectation was in the changed test |
| Scope | A hostname that resolves to an excluded address is not probed | Not run without the fix |
| Scope | TLD brute force compares only with domains a person entered | Written with the fix |
| Scope | Guessed names in the exclusions are never queried | Not run without the fix |
| Wildcards | Guessed names under a wildcard sub-zone are discarded | Yes (the reported case) |
| Findings | Cleaned text is always storable (NUL bytes, split characters) | Written with the fix |
| API | The request-metric method label is from a fixed set | Not run without the fix |
| API | Promoting a name that is already a target | Not run without the fix |
| Database | Session settings reach the connections; an overrunning statement is ended | Written with the fix |
| Configuration | Two settings that would make every sign-in fail are refused | Written with the fix |
| Sources | Subdomain Center: parsing, scope, refusal of names outside the domain, failure of the service | New feature |
| Benchmark | `TestBenchAPI` (build tag `bench`) | Not part of the suite |

"Not run without the fix" means the test passes with the fix and was written from the reviewer's
analysis of the code; nobody watched it fail first. Those fixes are supported by reading, not by a
failing test.

## Not covered by any test

- The timing of lease renewal and of the retried save of a scan's result (needs fault injection
  into the database connection).
- The notification retry schedule over hours.
- The project form fix (no browser test, no front-end unit tests).
- Everything that depends on the real scanning programs: all tests use stand-ins that replay
  recorded output.
- A real scan on this branch.

## How to repeat

```sh
cd /opt/watchtower-review
scripts/dev.sh go vet ./...
scripts/dev.sh gotest ./...            # needs Docker; starts its own PostgreSQL
scripts/dev.sh npm run typecheck
scripts/dev.sh npm run build
sh scripts/bench.sh "label"            # only when no scan is running on the host
```
