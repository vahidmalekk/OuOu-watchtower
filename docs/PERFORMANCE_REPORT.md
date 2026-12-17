# Performance report, 17 December 2026

**No performance improvement was made or is claimed by this review.** This report says what was
measured, why the planned measurements were not taken, and what to measure and change first.

## What exists now

`scripts/bench.sh <label>` fills a throwaway PostgreSQL with synthetic projects (hosts, profiles,
DNS records, sources, events, findings, scans) and measures, through the real API handlers:

- time per request (average of several runs) for the dashboard, project list, asset list (first and
  last page), search, alerts, tools page and CSV export;
- the number of database queries and the time spent in the database per request;
- the time to save and to restore the pre-scan state of one project.

Sizes are set with `WATCHTOWER_BENCH_SIZES` (default `1000,10000,100000` hosts). The database
container is limited in memory and CPU so that results are comparable between runs. Nothing in it
touches an installation.

## What was measured

One run at 1,000 hosts, taken to check that the benchmark works. A scan was running on the same
host and the test suite was running at the same time, so the times are an upper bound and are not
a baseline.

| Metric | Before | After | Improvement % | Dataset size | Measurement method |
|---|---|---|---|---|---|
| Dashboard | 51 ms, 18 queries, 32 ms in the database | not changed | none | 1,000 hosts, 5 projects | `scripts/bench.sh`, average per request |
| Project list | 29 ms, 24 queries | not changed | none | same | same |
| Asset list, first page | 13 ms | not changed | none | same | same |
| Asset list, last page | 37 ms | not changed | none | same | same |
| Asset search | 24 ms | not changed | none | same | same |
| Alerts | 37 ms | not changed | none | same | same |
| Tools page | 31 ms, 23 queries | not changed | none | same | same |
| CSV export | 33 ms | not changed | none | same | same |
| Save pre-scan state (new in this branch) | — | 99 ms | new cost | 1 project, 200 hosts, 530 rows, 0.4 MB | same |
| Restore pre-scan state (new in this branch) | — | 230 ms | new cost | same | same |

The two last rows are a cost this branch adds: every scan saves the state of its project when it
first starts. At 200 hosts that is a tenth of a second. **It has not been measured for a large
project**, and it grows with the project (one copy of each of its rows in the inventory tables).

## What was not measured, and why

| Planned | Status | Reason |
|---|---|---|
| Baseline at 10,000 and 100,000 hosts | **Not run** | A scan was running on the host for the whole review. The conditions for this review put the installation's stability first and defer heavy runs; the session's permission check also refused the run for that reason |
| Before and after of the proposed indexes | **Not run** | Needs the baseline |
| Scan pipeline throughput (hosts per minute through ingestion) | **Not run** | Same |
| Front-end bundle and render timings | **Not measured** | Bundle size is in `TEST_REPORT.md`; no render profiling was done |
| Memory and goroutine profiles under load | **Not run** | Same |

## What to measure and change first

From reading the queries (database reviewer's report). Each is a hypothesis until measured.

1. **DNS records of one host** (`ListDNSRecordsForHost`): filters on an attribute no index serves,
   and is called once per resolved host in every scan. Expected to dominate scan time for large
   projects. Proposed: an expression index on `(project_id, (attributes ->> 'host'))` for DNS
   record assets.
2. **Dashboard**: 14 queries, several of which read every asset, source or event of all projects.
   Proposed: fewer passes, and counts kept per project.
3. **Lists**: every list also runs an exact count with the same filters, and accepts offsets up to
   one million. Proposed: counts only on request or capped, and the cursor only.
4. **Asset search and filters**: a contains-search cannot use the existing index; two filters on
   profile columns cannot use theirs. Proposed: a trigram index, and rewriting the two filters.
5. **Project delete**: cascades through four columns without an index. Proposed: the indexes, and
   deleting in the background.
6. **Tool statistics**: aggregate every execution ever stored, on a page that refreshes itself.
7. **Retention**: events, executions, observations, deliveries and audit entries are never removed,
   so every item above gets worse with age.
8. **Pre-scan state at scale**: measure save and restore at 10,000 and 100,000 hosts in one
   project, and the growth of the write-ahead log (the snapshot table is unlogged for that reason).

To take the baseline when no scan is running:

```sh
cd /opt/watchtower-review
WATCHTOWER_BENCH_SIZES=1000,10000,100000 sh scripts/bench.sh baseline
```
