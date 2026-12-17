# Performance report, 17 December 2026

**No performance improvement was made or is claimed by this review.** There is now a baseline at
1,000, 10,000 and 100,000 hosts, and one change (five indexes) was measured and not kept because it
showed no clear gain. This report gives the numbers and what to change first.

## What exists now

`scripts/bench.sh <label>` fills a throwaway PostgreSQL with synthetic projects (hosts, profiles,
DNS records, sources, events, findings, scans) and measures, through the real API handlers:

- time per request (average of several runs) for the dashboard, project list, asset list (first and
  last page), search, alerts, tools page and CSV export;
- the number of database queries and the time spent in the database per request;
- the time to save and to restore the pre-scan state of one project.

Sizes are set with `WATCHTOWER_BENCH_SIZES` (hosts). The database
container is limited in memory and CPU so that results are comparable between runs. Nothing in it
touches an installation.

## What was measured

Two full runs on 17 December, 01:33 and 01:41 UTC, when no scan was running on the host. The
complete tables (19 requests, three sizes, averages and percentiles, queries, database time,
response size, memory) are in [`benchmarks/results.md`](benchmarks/results.md).

### Baseline of this branch

Average time per request, in milliseconds. Each size is a separate database with five projects.

| Request | 1,000 hosts | 10,000 hosts | 100,000 hosts |
|---|---|---|---|
| Asset export (CSV), one project | 27 | 253 | **2,756** |
| Overview (dashboard), 18 queries | 51 | 226 | **1,263** |
| Vulnerability report of a project | 19 | 60 | 670 |
| Events, deep page | 26 | 163 | 661 |
| Assets, last page | 38 | 559 | 627 |
| Assets, search by part of a name | 30 | 112 | 425 |
| Project list, 24 queries | 36 | 97 | 376 |
| Services list for the filter | 24 | 108 | 260 |
| Alerts, first page | 45 | 66 | 208 |
| Assets, filter by service / port / HTTP status | 19-22 | 63-68 | 149-170 |
| Vulnerabilities, first page | 8 | 24 | 130 |
| Events, first page | 15 | 18 | 124 |
| Project detail | 11 | 27 | 84 |
| Assets, first page, all projects | 14 | 21 | 50 |
| Tools, 24 queries | 38 | 34 | 27 |
| Assets, first page, one project | 20 | 30 | 17 |
| Scans, first page | 19 | 20 | 10 |

In every slow request nearly all the time is spent in the database (dashboard: 1,238 of 1,263 ms).
The CSV export of a project of 20,000 hosts also takes 113 MB of memory in the API, and the
vulnerability report 73 MB.

The cost this branch adds to every scan, for one project:

| Project size | Rows saved | Size | Save before the scan | Restore |
|---|---|---|---|---|
| 200 hosts | 530 | 0.4 MB | 0.1 s | 0.26 s |
| 2,000 hosts | 5,300 | 3.6 MB | 0.6 s | 1.6 s |
| 20,000 hosts | 45,000 | 23.8 MB | 3.9 s | 3.6 s |

A restore happens only when a scan is run again after an interruption.

### One change tried, and not kept

A migration with five indexes was measured: the DNS records of one host, the asset list of one
project by time, a trigram index for search by part of a name, and events by type and by time.

| Metric | Before | After | Improvement % | Dataset size | Measurement method |
|---|---|---|---|---|---|
| Assets, search by part of a name | 425 ms | 377 ms | 11 | 100,000 hosts | `scripts/bench.sh`, average per request |
| Same | 112 ms | 135 ms | -21 | 10,000 hosts | same |
| Alerts, first page | 208 ms | 196 ms | 5 | 100,000 hosts | same |
| Same | 66 ms | 168 ms | -156 | 10,000 hosts | same |
| Overview (dashboard) | 1,263 ms | 1,150 ms | 9 | 100,000 hosts | same |
| Assets, first page, one project | 17 ms | 22 ms | -30 | 100,000 hosts | same |
| Same | 30 ms | 14 ms | 54 | 10,000 hosts | same |
| Tools (touched by none of the indexes) | 27 ms | 33 ms | -23 | 100,000 hosts | same |
| Scans, first page (touched by none) | 10 ms | 16 ms | -55 | 100,000 hosts | same |

**Conclusion: no improvement that can be told from noise.** Requests the indexes cannot affect
moved by 20 to 50 per cent between the two runs, in both directions, and the requests the indexes
were meant for moved by less, without a consistent direction across sizes. The migration was
therefore not committed. The reason is probably in how the queries are written (an exact count
with every list; a search condition the planner cannot match to an index while the search term is
an optional parameter), so the indexes need the query changes below to be of use.

Two limits of the benchmark showed here: one run per request set is too noisy to see a change
under about 50 per cent, and it does not measure a scan (so the index for the DNS records of one
host, which matters during scans, was not measured at all).

## What was not measured, and why

| Planned | Status | Reason |
|---|---|---|
| Scan pipeline throughput (hosts per minute through ingestion; DNS records of one host) | **Not measured** | The benchmark covers the API only |
| Each proposed index on its own, with query plans | **Not done** | Time; the combined run showed nothing clear |
| Front-end render timings | **Not measured** | Bundle size is in `TEST_REPORT.md` |
| Memory and goroutine profiles under concurrent load | **Not measured** | The benchmark sends one request at a time |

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

To repeat a run when no scan is running on the host (about eight minutes; the label names the run in
the results file):

```sh
cd /opt/watchtower-review
WATCHTOWER_BENCH_SIZES=1000,10000,100000 sh scripts/bench.sh "my change"
```

Before the next comparison, make the benchmark repeat each size three times and report the spread;
without that a change under about 50 per cent cannot be shown.
