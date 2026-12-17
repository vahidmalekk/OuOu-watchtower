# Engineering review, 16–17 December 2026

Branch `review/overnight-2026-12-17`, made in a separate checkout (`/opt/watchtower-review`).
**Nothing here is merged, pushed or deployed**, and the running installation was not touched.

## 1. Summary

The review read the whole repository, fixed what it could verify, and wrote down the rest.

- **The restart problem is fixed.** A scan that is interrupted and runs again now starts from the
  state saved before it, so it reports what an uninterrupted scan would have reported. Tests stop a
  scan at the start of each of its nine steps and compare inventory, events and queued notifications
  with a scan that was never interrupted; with the fix switched off those tests fail.
- **False "closed, then opened again" alerts are fixed** by a repeated-miss rule for ports and web
  answers, the rule DNS names already followed. This changes when a closure is reported (section 6).
- **Three scope problems are fixed**: excluded addresses were probed through hostnames that resolve
  to them; the TLD brute force accepted a domain that shared any one name server; the project form
  rewrote "include subdomains" on every target.
- **The work is not finished.** Of 213 code and deployment findings, 38 are fixed in full and 9 in
  part. There is a performance baseline up to 100,000 hosts but no improvement: the one change
  that was measured (five indexes) showed no clear gain and was not kept. The restore procedure,
  the browser test suite and the CI workflow have still never been run.
- **Watchtower is not ready for production** in the sense of the brief. It is ready to keep running
  where it runs now, with the fixes of this branch making it more trustworthy.
  [`PRODUCTION_READINESS.md`](PRODUCTION_READINESS.md) gives the reasons and the blockers.

| | |
|---|---|
| First-party files in the repository | 458 tracked files: 149 Go files, 26 front-end source files, 22 migrations, 17 query files, 22 Markdown documents, scripts, Compose and Docker files, and 142 screenshots |
| Files read by a reviewer | All Go source outside generated code, all SQL, all front-end source, all scripts, Compose and Docker files, all documents. Generated code (`internal/store/db`) was compared with the queries mechanically, not read. Screenshots: three opened |
| Files changed on the branch | 68 (3,600 lines added, 865 removed) in 17 commits, before the commit that adds these reports |
| Findings recorded | 213 in code and deployment, plus about 160 stale statements in 14 documents |
| Fixed | 38 in full, 9 in part; 3 documents rewritten, 8 new, 4 corrected, 6 given a dated correction note |
| Regression tests added | 21 test functions (206 in the suite, all passing at the last code commit), plus a benchmark. See [`TEST_REPORT.md`](TEST_REPORT.md) |
| Migrations added | 0020, 0021, 0022 (schema version 22) |

## 2. How the review was done

Eight reviewers read a copy of the branch in parallel, each with one area and no permission to
change anything: restart recovery, database, API and authentication, worker and outbound requests,
scan pipeline, front end, documentation, deployment. Every finding had to cite the code. Their
reports were then worked through in one place, most severe first, each fix with a test, and the
Go suite was run after each group of changes. A second pass re-read the changes (section 9).

What the reviewers could not do: run anything. Their findings are from reading. Where a finding
depends on how an external program behaves, it says so, and it is marked "not verified" below.

## 3. Review coverage

| Component | Files reviewed | Findings | Fixed | Partly | Remaining | Status |
|---|---|---|---|---|---|---|
| Restart recovery, change events (`worker`, `discovery`, `scheduler`) | 12 read in full | 21 | 8 | 4 | 9 | Main problem fixed |
| Database: schema, queries, migrations | 19 migrations, 17 query files, callers | 37 | 5 | 1 | 31 | Integrity fixed; performance not measured |
| API, authentication, configuration | 31 | 27 | 4 | 1 | 22 | No critical finding; hardening open |
| Worker, notifications, AI, tool runner | 34 | 26 | 6 | 1 | 19 | Reliability fixed; hardening open |
| Scan pipeline and tool adapters | 24, `runner.go` in full | 32 | 8 | 2 | 22 | Scope fixed; evidence rules open |
| Front end | 26 source files, 8 browser specs | 38 | 2 | 0 | 36 | One scope bug fixed; rest open |
| Deployment, scripts, CI | 25 | 32 | 4 | 0 | 28 | Scripts fixed; Compose hardening open |
| **Total** | | **213** | **37** | **9** | **167** | |

One more fix is not in a reviewer's list: the wildcard check for zones below a domain (reported by
the owner during the session), which brings the number fixed in full to 38. Several findings were
reported by two reviewers; they are counted once per reviewer here.

## 4. Issues

Every finding that was fixed, in full or in part, and the important ones that were not. IDs are the
reviewers' (F = recovery, DB = database, A = API, W = worker, PL = pipeline, FE = front end,
D = deployment). Evidence is the test that fails without the fix, or what was run. The tests named
"recovery tests" are in `internal/discovery/recover_test.go`.

| ID | Priority | Component | Problem | Root cause | Solution | Test evidence | Status |
|---|---|---|---|---|---|---|---|
| F1, F2, F3, DB-08 | P0 | Scan pipeline | A scan that ran again after an interruption lost alerts (a port stored before the interruption was "known"), reported changes between its own runs, and counted a miss twice | Results are written as the scan runs and compared with stored state; the second run compared with the first run's results | `internal/scansnap`, migration 0020: state saved at first start, restored before a later run | Recovery tests: interrupted at each of 9 steps, twice on an unchanged project, at shutdown. They fail with the restore switched off | Fixed |
| F4, DB-01 | P0 | Scheduler | A scan failed after its worker was lost left results that were never reported, and no later scan reported them | Events are stored during the scan, notifications only at the end; the end never came | The scheduler restores the state before such a scan, so the next scan reports everything | Recovery test "given up after a lost worker" | Fixed in part: no notification says that the scan failed |
| F10, W-17 | P1 | Worker | A database fault while saving a finished scan's result cost the whole scan | Saving was tried once | Retried for up to half a lease | Read; no test (needs fault injection) | Fixed, not tested |
| F9, W-03 | P1 | Worker | Twelve seconds without the database cancelled every running scan; a renewal could hang | Three failures ended the scan while the lease had most of a minute left; no time limit per call | Scan continues until shortly before the lease ends; each renewal is bounded | Read; worker suite passes; no test of the timing | Fixed, not tested. Ownership by worker ID alone is open |
| F5, PL-12 | P2 | Scan pipeline | A scan cancelled or handed back while being prepared was stored as failed, with a high-severity alert | The error of the interrupted call was tested before the reason for stopping | Reason tested first | Recovery test "stopped while it is prepared" | Fixed |
| F8, PL-08 | P2 | Change events | A host alternating between two addresses was reported once and never again | The event's key had no scan in it | Scan added to the key | Recovery test "moves back and forth" (not run without the fix) | Fixed. One change still gives two events (open) |
| F11, PL-17 | P1 | Change events | A port or site unreachable for one scan was reported closed, then opened | Decided on one observation | Reported after the project's "inactive after" scans in a row; migration 0022 | `unreachable_test.go` | Fixed; changes behaviour (section 6) |
| F17, F18, DB-12 | P3 | Scan pipeline | What an interrupted run added stayed: observations, and a target added by the TLD brute force without its event | Separate statements, nothing undone | Removed by the restore | Recovery tests | Fixed for interruptions; the target and its audit entry are still separate statements |
| PL-01 | P1 | Scope | An excluded address or range was probed when an in-scope hostname resolved to it | The exclusion was checked for address targets only | Such a host is left out of every probing step | `excluded_address_test.go` | Fixed |
| PL-02 | P1 | Scope | TLD brute force added a domain that shared any one name server with any root of the project, including roots it had added itself | Ownership test too weak | Whole name-server set must match a root a person entered; shared registrar and parking servers never count | `tldsweep_test.go` (new and updated cases) | Narrowed. Whether found domains should wait for a person is the owner's decision (section 10) |
| PL-05 | P2 | Scope | Guessing steps asked DNS about excluded names | Only "under the domain" was checked | Excluded names dropped before any query (variations, AI) | `nestedwildcard_test.go`, exclusions case | Fixed in part: DNS brute force still asks |
| PL-07, W-04 | P2 | Findings | A finding whose extracted text held a NUL byte or was cut inside a character failed to store, and an open finding was then resolved as "no longer reported" | Byte cuts, no cleaning, and a failed insert looked like silence | `tools.CleanText`; a scan in which a finding could not be stored resolves nothing | `internal/tools/text_test.go` | Fixed |
| PL-25 | P4 | Wildcards | When the wildcard question for a zone failed, guessed names there were stored as real | Failure read as "no wildcard" | Such names are discarded until a scan can ask | Read; variation tests pass | Fixed, not tested separately |
| owner report | P1 | Wildcards | Dozens of variations under zones that answer for any name were announced as new subdomains | Only the domain was checked; the rule added the same day needs three guesses per zone | Two made-up names are looked up in each zone that holds a hit | `nestedwildcard_test.go`; a real lookup showed the zones answer for anything | Fixed (commit da4d6a1; runs on the live server from its working tree) |
| W-02 | P2 | Notifications | An outage of ten minutes lost a scan's alerts | Five attempts covered 7.5 minutes | Twelve attempts, about three hours; migration 0021 | Read; delivery tests pass | Fixed. No "send again" for a dead delivery (open) |
| W-01, W-08 | P3 | Notifications | A database blip, or a worker without the master key, ended deliveries for good | Any error meant "channel gone"; no key meant "dead" | Both retried | Read; delivery tests pass | Fixed |
| W-16, DB-02 | P2 | Scan pipeline | A new host stored just before an interruption was never announced | Asset and event are separate statements | Fixed for interruptions by the restore | Recovery tests | Fixed in part: a database error between the two statements still loses the event |
| A-01 | P2 | API | Without signing in, a client could grow the API's memory until the process was ended | The request method, chosen by the client, was a metric label | Fixed set of labels | `metrics_label_test.go` | Fixed |
| A-03, DB-37 | P2 | API | Ten slow list requests left no connection for signing in | No time limit on statements | 25-second statement timeout on the API's connections; scheduler and worker exempt | `internal/store/store_test.go` | Fixed in part: requests have no deadline of their own |
| A-14 | P3 | Configuration | Some settings made every sign-in fail | Not checked at start | Checked | `config_test.go` | Fixed in part: other unchecked values remain |
| DB-04 | P3 | API | Promoting a name that was already a target answered 500 | A tolerated duplicate still ends the transaction | Insert that ignores a duplicate | API integration test, promote section | Fixed |
| FE-01 | P1 | Front end, scope | Saving any edit of a project rewrote "include subdomains" on every target | One tick-box for a per-target setting | Name-only targets are remembered and kept | Type-check only; no browser test | Fixed, not tested in a browser |
| FE-07 | P3 | Front end | Every non-passive tool was labelled "active (DNS queries)" | Two-way label for four levels | Four labels | Type-check | Fixed |
| D-01, D-03 | P1 | Scripts | The browser-test and lab scripts replaced the images of an installation on the same host | Same image tag | Own tag; lab runs without TLS on its own port | Syntax check; not run | Fixed, not run |
| D-02 | P1 | Scripts | Two test runs on one host destroyed each other's database | Fixed container names | Names carry the checkout | Used throughout this review | Fixed |
| D-04 | P2 | Operations | No backup of the secrets, no restore procedure | Never written | `scripts/backup.sh`, `docs/operations.md` | Syntax check only | Written, **not run** |
| A-02, D-07 | P2 | Deployment | The worker and every tool it starts can read the database owner's password | One secrets volume mounted everywhere | Not changed: needs a deployment test | — | **Open** |
| A-04 | P2 | Authentication | Anyone who knows the administrator's e-mail can keep that account locked; there is no reset | Lock per account, counter never decays | Not changed | — | **Open** |
| PL-03 | P2 | Scope | A host that stops resolving without "no such name" keeps its old address, which stays probed | Addresses are never cleared | Not changed | — | **Open** |
| PL-04 | P2 | Scope | The HTTP probe follows redirects to any host, and Nuclei has no redirect or internal-network restriction | Options not set | Not changed: the options must be checked on the pinned programs | — | **Open, not verified** |
| PL-06 | P2 | Findings | Findings are resolved when their template did not run (policy narrowed, URL cap) | A miss is counted whatever the reason | Not changed | — | **Open** |
| PL-10, PL-11 | P2 | Evidence | Wildcards that are aliases to rotating addresses pass; a past alias to a third party is remembered for ever | See the reviewer's report | Not changed | — | **Open** |
| DB-03 | P2 | Database | Deleting a large project is likely to time out | Cascades through columns without an index | Indexes proposed, not added (not measured) | — | **Open** |
| DB-20 | P1 at scale | Database | Reading a host's DNS records scans all records of the project, once per host | No index on the host attribute | Index proposed, not added: the benchmark does not measure scans | — | **Open** |
| DB-21 to DB-28 | P2 | Database | Dashboard, lists, counts, tool statistics and searches read whole tables | See `PERFORMANCE_REPORT.md` | Five indexes measured, no clear gain, not kept; the queries need rewriting | Baseline at 1,000, 10,000 and 100,000 hosts | **Open** |
| DB-40 | P2 | Database | History grows without bound | No retention | Not changed | — | **Open** |
| FE-02, DB-05 | P2 | Front end | Saving a project silently removes targets added since the form was opened | Whole list replaced, no version check | Not changed | — | **Open** |
| FE-04 | P2 | Front end | "Changes found by this scan" shows at most the newest 100 events and can say "No changes" | Client-side filter of one page | Not changed | — | **Open** |
| D-15 | P2 | CI | The workflow has never run | — | Not changed | — | **Open** |
| e2e | P2 | Tests | About 30 assertions of the browser suite no longer match the interface | Not re-run since 7 December | Not changed | — | **Open** |

The complete lists, with the open P3 and P4 items, are the reviewers' reports. They are kept in
`tmp/review/` of the review checkout and are not committed, because they quote the owner's
infrastructure in places; ask for them to be cleaned and added if they should live in the repository.

## 5. Architecture assessment

**Sound, and worth keeping:** one program in several roles with PostgreSQL as the only coordination
point; all outbound traffic in the worker behind a policy enforced at connection time; no shell and
validated arguments for every tool; evidence rules that refuse to read a failed run as absence;
adapters that record what the pinned program was observed to do; transactional creation of a scan's
notifications; hand-written SQL with generated code that matches it exactly.

**Weak:**
- `internal/discovery/runner.go` is 3,900 lines that plan, run, store, compare and notify. Every
  rule about scope and evidence is decided in several places in it, and the review's scope findings
  are the gaps between those places. The owner's rule against restructuring it was kept: the fixes
  are hooks and new files. A single function that answers "may this host be touched by an active
  step" would remove a class of bug.
- State is written one statement at a time while a scan runs. The saved pre-scan state now makes a
  whole scan repeatable, but inside a scan a failed statement between a change and its event still
  loses the event.
- The API reads whole tables for its summaries. This is invisible at today's size and will not be
  at 100,000 hosts.
- The documents described a different system. Architecture and database are rewritten; the threat
  model, testing strategy, front-end and tech-stack documents carry a dated list of corrections and
  still need their own rewrites.

## 6. Changed behaviour

These are changes a user will notice. They are also in `CHANGELOG.md`.

1. **Closures are reported later.** A port not found, or a site not answering, is reported after
   the project's "inactive after" number of scans in a row (default 3) instead of at once. Until
   then the port stays in the host's list. Projects that want the old behaviour set it to 1.
2. **Interrupted scans repeat cleanly.** When a scan starts again, the events of its interrupted run
   are removed and written again by the new run. An alert from the interrupted run that someone had
   already closed is therefore open again.
3. **TLD brute force adds fewer domains**, and never on the word of a domain it added itself.
4. **Notifications are retried for about three hours.**
5. **A scan failed after a lost worker leaves no trace in the inventory**; the next scan reports
   what it finds.

## 7. Reliability, database, front end, documentation

- **Reliability:** section 4, rows F and W. Not addressed: the worker has no health check and no
  recovery from a panic in one job; a delivery can arrive twice after a crash between sending and
  recording it.
- **Database:** three forward-only migrations, applied in a test to a version-19 database holding
  6,000 hosts with their profiles: existing rows byte-identical afterwards, defaults as intended,
  each in under 300 ms. No index or query was changed, because the one change that was measured showed no gain (section 8).
- **Front end:** two fixes. The review's 36 other findings are open, the largest being stale data
  in the project form, the truncated change list of a scan, and no code splitting.
- **Documentation:** `ARCHITECTURE.md`, `docs/database.md` and `ROADMAP.md` rewritten from the code;
  new `docs/operations.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` and the four reports;
  `README.md`, `CLAUDE.md`, `.env.example`, `docs/PROGRESS.md` corrected; six documents given a
  dated correction note.

| Document | Reviewed | Updated | Verified against code | Remaining problems |
|---|---|---|---|---|
| `README.md` | yes | partly | operating and limits sections | Feature table, diagrams and layout table miss newer tools and three scan steps; the first screenshot is stale |
| `ARCHITECTURE.md` | yes | rewritten | yes | — |
| `docs/database.md` | yes | rewritten | yes (from the migrations) | Tables as of 0019, with 0020–0022 in their own section |
| `ROADMAP.md` | yes | rewritten | yes | — |
| `CLAUDE.md` | yes | corrected | yes | The commit convention it states is not the one in the history |
| `docs/PROGRESS.md` | yes | header, next step, new entry | header only | Early entries are a log and are superseded by later ones; it describes the owner's servers (section 10) |
| `docs/user-guide.md` | yes | partly | the added passages | The new behaviour of this branch is described. About 12 older stale statements remain (card buttons, tool ticking, missing pages) |
| `docs/threat-model.md`, `docs/testing-strategy.md` | yes | correction notes | notes only | Need rewrites |
| `docs/frontend.md`, `docs/tech-stack.md`, `docs/open-decisions.md`, `docs/adr/README.md` | yes | correction notes | notes only | Need rewrites; ten decisions have no record |
| `docs/adapter-guide.md` | yes | no | — | Misses newer descriptor fields and levels |
| `docs/benchmark.md` | yes | two corrections | those two | "All tools" in its steps would tick the TLD brute force |
| `api/openapi.yaml` | yes | no | paths and roles match all 74 routes | Version, description, two response shapes, two input fields |
| `.env.example` | yes | four variables added | yes | Tunnel port in a comment |
| `docs/operations.md`, `CHANGELOG.md`, `CONTRIBUTING.md`, `SECURITY.md` | new | new | commands checked against scripts and Compose | Restore procedures not run |
| Screenshots | 3 of 142 opened | no | — | Stale |

## 8. Performance

No improvement is claimed. The benchmark was written (`scripts/bench.sh`) and, once the scan on
the host had finished, run at 1,000, 10,000 and 100,000 hosts. At 100,000 hosts the CSV export of a
project takes 2.8 s and the dashboard 1.3 s; deep pages and search take 0.4 to 0.7 s. A migration
with five indexes was then measured against that baseline: it showed no gain that can be told from
the noise between two runs, so it was not committed.
[`PERFORMANCE_REPORT.md`](PERFORMANCE_REPORT.md) has the numbers and what to change first.

## 9. Second pass over the changes

The changes were re-read as another engineer's work. What that found:

- The first version of the closed-port rule kept the found ports and the kept ports in one slice
  that shared memory; fixed before commit.
- The pre-scan state of a scan that is running across the upgrade to this version does not exist,
  so that one scan, if interrupted, behaves as before. Documented.
- A restore deletes the events of the interrupted run, and with them an alert closure. Accepted and
  documented (section 6).
- The repeated-miss rule keeps an unconfirmed port in the list without saying so in the interface.
  Left open.
- The new Subdomain Center source could not be tried against the real service; it is off by default
  for that reason.
- The statement timeout on the API's connections would have cut off the scheduler's restore of a
  large project, which runs on those connections; the scheduler lifts the limit for its own pass.

## 10. Decisions for the owner

1. **Merge and deploy this branch?** It contains three migrations (forward only) and changes when
   closures are reported. Take a backup first.
2. **Push the wildcard fix** (commit da4d6a1). It runs on the live server from uncommitted files and
   is not on GitHub; the session's permission check refused the push.
3. **TLD brute force:** keep adding matching domains at once, or hold them at DNS level until a
   person confirms them? The second is safer and changes the decision of 16 December.
4. **"Inactive after" also governs ports and web answers now.** Is the default of 3 right for
   closures, or should projects default to reporting on the first miss?
5. **Subdomain Center** is off unless ticked, because it is untested against the real service.
6. **Operators can switch a project to vulnerability checks.** Intended, or administrators only?
7. **`docs/PROGRESS.md` describes your servers** (which destinations are blocked, the Telegram
   tunnel, paths, the second server) in a public repository. Move those passages out?
8. **Per-service secrets** (so that the worker cannot read the database owner's password) need a
   change to the Compose file that should be tried on a test installation first.

## 11. Remaining technical debt and next milestones

In `ROADMAP.md`, "Next: hardening for production". In short: finish the open P1 and P2 findings
above; run the restore drill, the browser suite, CI and the large benchmark; then the measured
database work, retention, and metrics for scans and deliveries.

## 12. Commits on the branch

```
c018f88 API connections end statements that run too long
e4e83ee Excluded names are not queried by guesses; unconfirmed guesses are not stored; smaller fixes
22a213e Docs: roadmap, changelog, contributing, security policy; corrections to stale documents
7641823 Docs: architecture and database documents describe what is built; operations guide; backup script
12cb0e0 A port or site is reported gone only after repeated misses
f8dab9d e2e and lab scripts build their own image tag
1f2bbba Add Subdomain Center as a subdomain source
c46f851 Benchmark: API latency, queries and database time on synthetic data
83db21b Project form: targets added as "the name only" keep that setting on save
125993b Notifications: retry for about three hours, and never discard on a transient fault
6fc8269 API: the request-metric method label comes from a fixed set
2d70e98 TLD brute force: a stricter test of "same owner"
db71b79 Scan pipeline: excluded addresses are not probed; finding texts are always storable
e9a2d01 Worker: a short database interruption no longer cancels or loses a scan
067d865 A restarted scan starts from the state before it, not from its own partial results
8ff0565 dev.sh: name the throwaway test database after the checkout
da4d6a1 Variation steps: ask whether a sub-zone answers for any name
```

The first commit of the branch's base, `6c72eb9`, is the state of the live repository. The commit
that adds these reports follows the list.
