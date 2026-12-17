# Production readiness, 17 December 2026

> Updated after the first v1.0 hardening session (branch `release/v1.0-hardening`). Points 6 to 8
> below changed; the rest stands. The list of what is left, by priority, is
> [`REMAINING_FINDINGS.md`](REMAINING_FINDINGS.md).

## Conclusion

**Watchtower is not ready to be called production-ready.** After this branch it is a more
trustworthy tool for the way it is used today: one small team, one host, projects of a few thousand
hosts, an operator who watches it.

It is not ready for an installation that nobody watches, that holds data that cannot be lost, or
that is much larger, because the following have never been shown to work:

1. **Restoring from a backup.** The procedure and a script were written in this review. Neither has
   been run. Until a restore has been done once, there is no backup.
2. **The browser test suite and the CI workflow.** The browser suite last ran on 7 December and
   about 30 of its assertions no longer match the interface. The CI workflow has never run.
3. **Behaviour at scale.** The API was measured up to 100,000 hosts: the dashboard takes 1.3 s and
   a CSV export 2.8 s and 113 MB of memory. A scan has not been measured at any size, and one query
   that runs once per host in every scan reads all DNS records of the project.
4. **Growth.** No table of history is ever trimmed.
5. **This branch itself on a real installation.** It passes its tests on synthetic data. It has not
   run a real scan, and it changes how every scan starts and when closures are reported.

And these known weaknesses are open:

6. The worker, and every scanning program it starts, can read the database owner's password.
7. Anyone who knows the administrator's e-mail address can keep that account locked, and there is
   no way to reset it short of the database.
8. With "follow redirects" on, the HTTP probe follows a redirect to another public host outside the
   project. It can no longer reach an excluded or internal address, and the vulnerability scanner is
   kept off both as well (enforced by httpx and Nuclei themselves since the hardening session).

## By category

"Before" is the state of `main` at the start of the review; "after" is this branch.

| Category | Before | After | Evidence | Remaining blockers |
|---|---|---|---|---|
| Restart and crash recovery | An interrupted scan lost alerts or reported false changes; documented as a known issue | A repeated scan reports what an uninterrupted one would | Recovery tests at each of nine steps; they fail without the fix | Not exercised on a real installation; a scan running across the upgrade is not covered |
| False change alerts | One missed observation produced "closed" then "opened" | Reported after repeated misses | `unreachable_test.go` | The interface does not show that a port is unconfirmed |
| Data integrity | State and events written separately; duplicate insert ended a transaction | Interruptions covered by the restore; the duplicate insert fixed | Recovery tests; API test | A database error between a change and its event still loses the event; a project save can drop targets added meanwhile |
| Scope and authorization | Excluded addresses probed through hostnames; weak ownership test in TLD brute force; guesses asked about excluded names | All three fixed or narrowed | Three new tests | Redirects; stale addresses of hosts that stopped resolving; DNS brute force and exclusions; operators can raise a project's level |
| Authentication | Sound design; lockout usable against the administrator | Unchanged | Reviewed | Lockout; no account reset |
| Secrets | Encrypted at rest; one volume for all services | Unchanged | Reviewed | Per-service secrets |
| Notifications | Lost after 7.5 minutes of outage; discarded on a transient database fault | Retried for about three hours; kept on transient faults | Worker tests pass; no test of the timing | No "send again"; a delivery can arrive twice after a crash |
| API robustness | Unbounded metric labels; no statement time limit | Both fixed | Two new tests | No request deadline; no limit on concurrent expensive requests |
| Performance | Not measured | Measured, not improved | Baseline at 1,000, 10,000 and 100,000 hosts; five indexes tried without clear gain | Query rewrites; scan throughput not measured; benchmark too noisy for small changes |
| Database | Sound schema, 19 migrations | 22 migrations; upgrade tried on a copy with data | Upgrade test: rows identical, under 300 ms each | Retention; indexes; long migrations lock tables |
| Tests | Go suite passing; browser suite stale | Go suite larger; browser suite still stale | `TEST_REPORT.md` | Browser suite; CI; no fault injection |
| Observability | Logs, request metrics, a health page | Unchanged apart from safer labels | Reviewed | No metrics for scans, queue or deliveries; worker has no health check |
| Backup and restore | Not documented | Documented, script written | Syntax check only | **Never run** |
| Deployment | Compose, hardened containers; test scripts could replace live images | Test scripts isolated | Reviewed; scripts not run | Per-service secrets; browser sandbox; log rotation; resource limits |
| Documentation | Described an earlier design | Architecture, database, roadmap, operations rewritten | Checked against code | User guide, threat model, testing strategy, README tables |
| Dependencies | Pinned | Unchanged | Static analysis clean | Vulnerability database could not be reached from the host; not checked |

## What "ready" would need

In order:

1. Deploy this branch to a test installation, run real scans, interrupt one on purpose.
2. Run a backup and restore it to an empty host.
3. Bring the browser suite up to date and run CI once.
4. Rewrite the slow queries named in the performance report, measuring against the baseline.
5. Add retention.
6. Close the three known weaknesses above (6 to 8).
7. Then decide again, with that evidence.
