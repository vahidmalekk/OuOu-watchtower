# Roadmap

Watchtower's purpose is continuous reconnaissance and attack-surface monitoring of systems its owner
is authorized to assess. Work is ordered by what makes the discovery workflow complete and
trustworthy. "Done" below means built and covered by an automated test or a recorded run; the
evidence and the limits of each item are in [`docs/PROGRESS.md`](docs/PROGRESS.md), the current
assessment in [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md).

## Done

**Foundation.** One Go binary in several roles, PostgreSQL schema and forward-only migrations,
first-run setup, sessions, API tokens, three roles, audit log, health and readiness, a metrics
endpoint for the API, the React front end and its design tokens, a hardened Compose deployment with
built-in HTTPS.

**Discovery.** Projects with domains, subdomains, addresses and ranges; exclusions by name, pattern,
address and range; one scope decision point. Subdomain sources: Subfinder, crt.sh, Subdomain Center,
the Wayback Machine, Amass, DNS brute force, alterx variations, AI guesses, and TLD brute force.
DNS resolution and record collection with the domains' own name servers first, wildcard detection
for domains and the zones below them, reverse DNS for address targets. Port scan (naabu), HTTP probe
and technology detection (httpx), virtual hosts, screenshots, service identification and
misconfiguration checks (Nmap), vulnerability checks (Nuclei) with a template policy, triage and a
per-project report.

**Change detection and alerting.** New and inactive assets, DNS and address changes, ports opened
and closed, HTTP status changes, findings found and resolved; evidence rules that keep a failed or
partial run from counting as absence; an Alerts page with closing and history; Mattermost, Telegram
(one card per host, subscribers with approval) and webhook channels.

**Operation.** A scan queue in PostgreSQL with leases, retries and limits that can be changed while
running; scans that start again from the state before them after an interruption; a backup script
and an operations guide.

**AI, optional.** An assistant for one project or all of them, opinions on findings and service
scans, subdomain guesses; five providers including a self-hosted one.

## Next: hardening for production

**Blocker for a production release: demonstrate backup and restore.** Run a complete backup and
restore on a disposable installation, with synthetic data and a known encrypted value, and fix the
procedure where it fails (problems found by reading are listed in
[`docs/REMAINING_FINDINGS.md`](docs/REMAINING_FINDINGS.md)). No v1.0.0 release before this is done.
Then, in order: per-service secrets, an account-unlock path, the browser suite and CI, the measured
database work, retention.

The first hardening session (December 2026) fixed restart recovery, analyst decisions across
restarts, complete-or-failed exports, scope safety of the probes, the evidence for resolving
findings, and worker panics; see [`CHANGELOG.md`](CHANGELOG.md).

In order of risk to a real installation. The first group came out of the engineering review of
2026-12-17 and is described finding by finding in
[`docs/FULL_ENGINEERING_REVIEW.md`](docs/FULL_ENGINEERING_REVIEW.md).

1. **Finish the review's open findings**: request deadlines and a statement timeout in the API;
   per-service secret mounts so that the worker cannot read the database owner's password; account
   lockout that cannot be used against the only administrator, with a reset path; redirects and
   internal addresses in the HTTP probe and in Nuclei; excluded names in brute force and variations;
   findings resolved because their template did not run.
2. **Run what has only been written**: the restore drill, the browser test suite (it no longer
   matches the interface), the CI workflow, the benchmark at 100,000 hosts.
3. **Measured database work**: the indexes and query changes the review recommends, each with a
   before and after from `scripts/bench.sh`; batching of ingestion (about 60 host names per second
   today).
4. **Retention** for observations, events, tool runs and deliveries, without re-announcing changes.
5. **Observability**: metrics for scans, tools and deliveries; a worker health check and metrics;
   a warning when the disk fills.
6. Live verification with real API keys and a real Mattermost server; the AI features against real
   models.
7. Push updates in place of polling; cron expressions; per-project roles; project-specific credentials.
8. Multi-architecture images, a first tagged release, a changelog kept from then on.

## Later: more discovery

Certificate monitoring, web path discovery, assignment of findings to people, a worker API for
workers that must not reach the database.
