# Roadmap

**Strategy (revised 2026-12-07 by the owner).** Watchtower's purpose is continuous reconnaissance and
attack-surface monitoring. Work is prioritised by what makes the discovery workflow complete and
trustworthy, not by building platform features in isolation. The original nine sequential phases were
replaced by the milestones below; the owner no longer approves each phase separately, only blocking
architectural decisions, destructive operations, significant security risks and changes outside the
project's scope.

Everything already built and tested is preserved. "Verified" means demonstrated by an automated test or
a recorded run in this repository; evidence is in `docs/PROGRESS.md`.

## Milestone 1 — Foundation ✅ (2026-12-07)

Single Go binary, PostgreSQL schema and migrations, authentication (first-run setup, sessions, API
tokens, three roles), audit log, health and readiness, metrics endpoint, React front end and design
system, hardened Docker Compose deployment.

## Milestone 2 — End-to-end discovery ✅ (2026-12-07)

The minimum functional product: create a project → authorize a domain → choose tools → store API keys →
set an interval → add Mattermost or Telegram → run a real scan → see normalized results → run again →
see changes → get notified.

| # | Criterion | Status |
|---|---|---|
| 1 | Projects with domains, subdomains, IPv4/IPv6 addresses and CIDR ranges; exclusions; server-side canonicalisation and validation; creation wizard with file import and review; editable afterwards | ✅ verified (unit, API and browser tests) |
| 2 | Scope is one decision point; exclusions win; discovered third-party assets (CNAME targets, resolved IPs) are recorded as out of scope and never resolved or scanned | ✅ verified |
| 3 | Subfinder 2.17.0 and dnsx 1.3.1 built from pinned source into the worker image, detected at run time with their real versions | ✅ verified in the running lab |
| 4 | Subdomain enumeration: Subfinder (passive) and dnsx brute force (active DNS) | ✅ dnsx brute force verified end to end with the real binary; Subfinder adapter verified against the real binary's output and command line, and in a live passive run — see PROGRESS for exactly what was and was not exercised |
| 5 | DNS resolution, A/AAAA/CNAME/MX/NS/TXT record collection, IP assets and relationships | ✅ verified end to end with the real binary |
| 6 | Wildcard DNS detection: wildcard matches neither become assets nor count as verified | ✅ verified end to end |
| 7 | Normalization, de-duplication to one canonical asset, additive source attribution, per-scan observation history | ✅ verified |
| 8 | Tools page: module membership, global and per-project enable/disable with the effect explained, schema-validated settings, versions and health per worker, statistics, last error | ✅ verified |
| 9 | API credentials through the UI: provider list taken from the installed tool, write-only keys, envelope encryption, injected through a 0600 file, never in argv, environment, logs or stored output | ✅ verified |
| 10 | Persistent queue with transactional claims and leases; scheduled (interval) and manual scans; one active scan per project; cancel; retry after worker loss; timeouts; cluster-wide and per-worker limits derived from CPU and memory limits | ✅ verified (concurrency tests with the race detector) |
| 11 | Live scan progress from real tool state; last scan, next scan and scheduler/worker health on the overview and project pages | ✅ verified |
| 12 | Asset inventory with search, filters, detail (sources, relationships, observations, change history) and CSV export | ✅ verified |
| 13 | Change detection: new assets, DNS record added/removed, IP address changed, asset inactive, asset active again; baseline handled separately; idempotent | ✅ verified |
| 14 | Evidence-based inactivity: only authoritative "no such name" in a completed run counts; failed, cancelled, timed-out or empty resolver runs never do | ✅ verified |
| 15 | Mattermost, Telegram and generic webhook channels; event and severity filters; test message; delivery history; retries with back-off; one message per scan and channel | ✅ verified against a lab endpoint (not against a real Mattermost or Telegram server) |
| 16 | Outbound network policy for notification destinations enforced after DNS resolution; redirects not followed; internal networks only by explicit allow-list | ✅ verified |
| 17 | The whole workflow demonstrated in a browser against a closed lab, with screenshots and accessibility checks | ✅ `scripts/e2e.sh` |

### Deliberately left out of Milestone 2

These were in the original plan and are **not built**. None blocks the workflow above.

- Cron expressions and per-module schedules (schedules are per project, by interval).
- Server-Sent Events: pages poll every 1.5–10 seconds instead (ADR-0007 not implemented).
- A separate Certificate Transparency adapter (Subfinder already queries CT sources).
- Project-specific credentials, credential validation and expiry metadata (credentials are global;
  a rejected key shows up as a tool warning).
- Per-project tool *settings* (per-project enable/disable exists; settings are global).
- Notification templates, digests on a timer and per-channel rate limits.
- Storing complete raw tool output (only a redacted tail of the error stream is kept).
- Project-level membership and authorization (roles are global).
- Asset tags, alternative sort orders, bulk actions.
- Any module that consumes IP or CIDR targets (they define scope only).

## Added after Milestone 2 ✅ (2026-12-07, owner requests)

Name-pattern exclusions (`review-*`); host profiles — IP address, CDN/WAF detection, HTTP status,
open ports (naabu), technologies (httpx) — with filtering by technology or service; a third, opt-in
permission level for active probing. Details and what is not verified: `docs/PROGRESS.md`.

Vulnerability checks with Nuclei (templates updated before every scan), a fourth opt-in permission
level, a Vulnerabilities page, per-channel severity threshold for vulnerability alerts, and the Nuclei
report attached to new-subdomain alerts.

Still open from the Milestone 4 list: real service identification on open ports, certificate monitoring,
web path discovery, vulnerability *management* (assignment, accepted risk, manual status), IP/CIDR-driven
discovery.

## Milestone 3 — Hardening and release readiness (next)

Ordered by risk to a real deployment.

1. **Live verification on an owner-authorized domain** with real API keys, a real Mattermost and a real
   Telegram bot; fix whatever that reveals.
2. TLS guidance and a reverse-proxy example; `Secure` cookies end to end.
3. Observability for discovery: Prometheus metrics for queue depth, running/finished scans, tool
   durations and failures, findings accepted/rejected, deliveries; a worker metrics endpoint; disk-usage
   monitoring.
4. Data retention jobs (observations, finished scans, deliveries) and observation partitioning once
   volume is measured; reproducible benchmarks with published results.
5. Server-Sent Events in place of polling.
6. OpenAPI: generated server and client, or a formal decision to stay hand-written (open question Q15).
7. Cron expressions and per-module schedules.
8. Project membership (per-project roles); project-specific credentials.
9. Backup/restore and upgrade drills; multi-architecture (arm64) images; CI actually running.
10. Full threat-model review; accessibility testing with screen readers on another system.
11. CLI client commands; contributor documentation; first tagged release.

## Milestone 4 — Further discovery modules

The module and tool interfaces (`internal/tools`, `internal/discovery`) are designed so that these are
additions, not rewrites. To be prioritised with the owner:

IP asset discovery · port and service discovery · HTTP reconnaissance · certificate monitoring ·
technology identification · web application path discovery · vulnerability discovery and management ·
Amass and other enumeration tools.

Each needs: a tool descriptor with a settings schema, an adapter (argument builder + streaming parser),
new asset and relationship types, an intrusiveness level above 1 (and therefore the per-input scope
check), and tests against the real binary in the lab.
