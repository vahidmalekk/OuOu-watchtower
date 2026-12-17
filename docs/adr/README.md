# Architecture Decision Records

> **Status (2026-12-17).** Records 0001 to 0012 were written before the code and are amended by what
> was built: processes coordinate through rows and polling, not `LISTEN/NOTIFY` (0001, 0007); the
> queue is the `scans` table, there is no `internal/queue` (0002); observations are not partitioned
> (0004); the master key comes from a file and there is no rotation command (0005); the outbound
> policy is `internal/notify/netpolicy.go` (0006); the API contract test compares the document with
> the hand-kept list `api.Routes()` (0010). Decisions taken since and not yet written up as records:
> the screenshot service, the virtual-host scan, Nmap packaging, built-in TLS, AI calls from the
> worker, the TLD brute force exception to the scope rule, worker limits in the database, alerts,
> offset pagination, and the save and restore of the state before a scan (`internal/scansnap`).

One file per decision, numbered, never deleted (superseded records link to their replacement).
Status as of 2026-12-07: ADR-0001 to ADR-0009 were **accepted** by the owner with the Phase 0 approval
(ADR-0006 with the amendment recorded in it). ADR-0010 is accepted but **not yet implemented**.
ADR-0011 and ADR-0012 are **provisional** — taken during Phase 1 and awaiting confirmation.

Template: Context · Considered alternatives · Decision · Reasoning · Trade-offs · Consequences.

---

## ADR-0001 — One Go binary, several roles; PostgreSQL as the only coordination point
**Context.** API, scheduler and workers must share logic and be deployable as separate containers,
with more workers added later.
**Alternatives.** (a) Separate binaries per service. (b) API calls workers over RPC. (c) A message broker.
**Decision.** One binary with subcommands (`server`, `worker`, `migrate`, …). Processes coordinate only
through PostgreSQL rows and `LISTEN/NOTIFY`.
**Reasoning.** One build, one version, no service discovery, no broker to operate; adding a worker is
starting another container.
**Trade-offs.** PostgreSQL is a single point of failure and every worker needs database credentials.
**Consequences.** Remote workers in untrusted networks need a future worker API.

## ADR-0002 — Purpose-built PostgreSQL job queue
**Context.** Jobs need the specified states, leases, per-project limits, dependencies within a scan,
cancellation, and tool-level progress.
**Alternatives.** River (mature PostgreSQL queue for Go); Redis/NATS-based queues; in-memory scheduler.
**Decision.** Implement the queue in `internal/queue` on `FOR UPDATE SKIP LOCKED` with leases.
**Reasoning.** The job table is also a domain table shown in the UI; its states and limits are product
behaviour. Owning it keeps one schema and no impedance mismatch.
**Trade-offs.** We carry the correctness burden a library would have absorbed (leases, retries, clock
issues). Mitigated by a dedicated concurrency test suite.
**Consequences.** Revisit (open decision D1) if the implementation grows beyond a small, well-tested core.

## ADR-0003 — Scheduler runs inside the API process under an advisory-lock leader election
**Alternatives.** Separate scheduler container; scheduler in workers; external cron.
**Decision.** A loop in the API process acts only while holding a PostgreSQL advisory lock. It can be
disabled by flag so a dedicated scheduler process remains possible.
**Reasoning.** Fewer containers for a small installation; safe with replicas.
**Trade-offs.** Scheduling pauses while the API restarts; persistent `next_run_at` and the missed-run
policy cover the gap.

## ADR-0004 — Uniform asset model with separate permanent attribution and partitioned history
**Context.** Many asset types now and later; several sources per asset; high observation volume.
**Alternatives.** A table per asset type; observations as the only attribution record; ClickHouse now.
**Decision.** `assets` (canonical, unique per project/type/value, JSONB attributes validated per type),
`asset_sources` (one row per independent source, kept forever), `asset_relationships` (typed edges),
`observations` (append-only, monthly partitions, retention by partition drop) behind an
`ObservationStore` interface.
**Reasoning.** New asset types need no schema redesign; attribution survives history retention; the
analytical part is isolated for a later move.
**Trade-offs.** Weaker typing than per-type tables; some queries need expression indexes.

## ADR-0005 — Envelope encryption for credentials with an externally supplied master key
**Alternatives.** Single-key encryption; `pgcrypto`; an external vault as a hard dependency.
**Decision.** AES-256-GCM per-secret data keys wrapped by a master key from a file/secret or environment
variable; associated data binds ciphertext to its row; versioned keys and a rotation command.
**Reasoning.** Database theft alone reveals nothing; rotation is cheap; no extra service.
**Trade-offs.** Key management becomes the operator's responsibility; a lost key is unrecoverable.

## ADR-0006 — All outbound network I/O happens in workers
**Context.** Notifications, credential validation and discovery all make outbound requests; the API is
the component exposed to users.
**Alternatives.** API sends notifications and validates credentials directly.
**Decision.** The API container has no route to the internet. Notification dispatch, test-sends and
credential validation are queued and executed by workers through a dial-time network policy.
**Reasoning.** Removes server-side request forgery from the user-facing process entirely and puts one
egress policy in one place.
**Trade-offs.** "Test" buttons become short asynchronous operations; a deployment with no running worker
cannot send notifications.
**Amendment (owner, 2026-12-07).** Network placement is one layer, not the SSRF defence. Every outbound
request made on a user's behalf must also pass: destination validation at dial time (after DNS resolution;
loopback, private, link-local, metadata and Compose-network ranges refused unless explicitly allow-listed
by an administrator), a redirect policy (not followed by default; if followed, each hop re-validated),
scheme and port restrictions, response size and time limits, and an authorization check on who may
configure the destination. These live in `internal/netpolicy` and are test-covered in Phase 7.
**Status in code.** Phase 1: the API container is on internal networks only (verified: no route out).

## ADR-0007 — Server-Sent Events fed by LISTEN/NOTIFY for live updates
**Alternatives.** WebSockets; client polling.
**Decision.** Workers `NOTIFY` resource IDs; the API fans out over SSE; clients refetch.
**Reasoning.** One-way updates only; plain HTTP; no state in the API; works with several API replicas.
**Trade-offs.** One extra fetch per update; notifications can be missed, so clients also refetch on
reconnect and on an interval.

## ADR-0008 — Intrusiveness levels instead of a passive/active flag
**Context.** "Passive-only" is ambiguous for DNS resolution, and future modules differ greatly in impact.
**Decision.** Levels 0 passive, 1 DNS, 2 probe, 3 intrusive; projects set a ceiling; tools declare a
level; level ≥ 2 inputs must individually be in scope.
**Trade-offs.** Slightly more to explain in the UI than one switch.

## ADR-0009 — External tools compiled from pinned source in the worker image
**Alternatives.** Download release archives; use upstream images; install at run time.
**Decision.** `go install <module>@<tag>` in a build stage, binaries copied into the runtime image.
**Reasoning.** Same procedure on amd64 and arm64; module checksum verification; no network at run time.
**Trade-offs.** Longer image builds; a tool not written in Go needs a different recipe.

## ADR-0010 — OpenAPI document is the source of truth for the REST API
**Decision.** `api/openapi.yaml` is written first; Go server interfaces and the TypeScript client are
generated; CI fails if generated code is stale.
**Trade-offs.** Generator constraints on handler shape; worth it for a public API.
**Status in code.** Not implemented in Phase 1: handlers are hand-written and a contract test compares
the document's operations with the router's. Adopting the generator (or formally changing this ADR) is
an open decision for the owner before Phase 2 adds many endpoints.

## ADR-0011 — First-run secrets are generated automatically (provisional)
**Context.** `docker compose up -d` must work with no manual step, and no default credentials may ship.
**Alternatives.** Require operator-supplied secret files; ship defaults (rejected outright).
**Decision.** A one-shot `init` service creates any missing secret (database owner password, application
role password, one-time setup code) with 192 bits of randomness in a dedicated volume and never overwrites
an existing file. Pointing `WATCHTOWER_SECRETS_DIR` at a directory supplies your own.
**Trade-offs.** Secrets live on the same host as the data (separate volume). The owner password file is
world-readable *inside that volume* because PostgreSQL runs under a different UID; the volume is mounted
only into Watchtower's own containers.
**Consequences.** The credential master key (Phase 4) will follow the same mechanism unless decided otherwise.

## ADR-0012 — Two database roles; audit log is append-only by grant (provisional)
**Decision.** Migrations run as `watchtower_owner`. The application connects as `watchtower_app`, which
has no DDL rights, cannot UPDATE/DELETE/TRUNCATE `audit_logs`, and cannot modify `roles` or the
migration table. Grants are re-applied on every `migrate` run.
**Reasoning.** An SQL injection or a compromised API process cannot rewrite the audit trail or the schema.
**Trade-offs.** The owner role is the PostgreSQL superuser created by the official image; a dedicated
non-superuser owner is a possible hardening step.


## ADR-0013 — One scan is the queue unit; schedules are per project (2026-12-07)
**Context.** The Phase 0 design had scan → job (per module) → tool execution, with module-level
schedules. The owner asked for the working end-to-end workflow first.
**Decision.** A scan *is* the queued unit: it runs every enabled module for its project in order
(wildcard check → enumeration tools in parallel → DNS resolution → confirmation of missing names), and
its tool executions are the unit of progress. A project has one interval schedule.
**Reasoning.** The modules are a pipeline — resolution consumes what enumeration found — so separate
queue entries would need cross-job ordering for no present benefit. One row per scan also makes
"one active scan per project" a single partial unique index.
**Trade-offs.** No per-module schedule (for example enumeration daily but DNS monitoring hourly) and no
cron expressions yet. A long enumeration delays that scan's resolution step.
**Consequences.** Per-module schedules can be added later as scans with a module subset; the
`tool_executions.module_id` column already records the module.

## ADR-0014 — Notifications are one digest per scan and channel (2026-12-07)
**Alternatives.** One message per event; timed batches.
**Decision.** When a scan is finalized, each matching channel gets one delivery listing that scan's
matching events, inserted in the same transaction as the scan's final state (transactional outbox).
A unique index on (channel, scan) makes repeats impossible.
**Reasoning.** A scan can produce hundreds of events; per-event messages would flood chat channels and
hit provider rate limits. The scan is the natural batch.
**Trade-offs.** No immediate per-event messages while a long scan is still running; long digests are
truncated to 30 lines with a count of the rest.

## ADR-0015 — Inactivity needs an explicit negative answer (2026-12-07)
**Context.** dnsx prints nothing for a name it could not resolve, whether the name is gone or the
resolver failed. Treating silence as absence would make a resolver outage look like the whole attack
surface disappearing.
**Decision.** After the resolution step, names that returned nothing are checked again with
`dnsx -rcode nxdomain`; only names in that output count as missing, and only if both tool runs
completed. If nothing at all resolved while assets were previously verified, the scan is marked
partially completed with a warning and no asset is touched. An asset becomes inactive after the
project's configured number of consecutive misses.
**Trade-offs.** Two DNS passes per scan for missing names; a name that exists but has none of the
queried record types is never marked inactive (and never verified).

## ADR-0016 — Polling instead of Server-Sent Events for now (2026-12-07)
ADR-0007 is not implemented. Pages poll (1.5 s on a running scan, 2–10 s elsewhere). This is simple and
correct at the current scale; SSE remains the plan (Milestone 3) and needs no schema change.

## ADR-0017 — Nuclei: release binary, run-time templates, level 3 (2026-12-07)
- **Binary.** Unlike the other tools (ADR-0009, compiled from pinned source), Nuclei is copied from the
  official release archive, pinned by the SHA-256 values of the release's checksum file. Reason: its
  build needs more memory than the 3.8 GiB shared build host has. Consequence: trust in the release
  artefact instead of the module checksum database; revisit when a larger builder exists.
- **Templates.** Not baked into the image: the owner requires them to be current before every scan, so
  the worker runs `nuclei -ut` as a recorded pipeline step into a persistent volume (`tooldata`). The
  worker therefore fetches from GitHub at scan time. A failed update falls back to the installed
  templates with a warning; no templates means no check.
- **Permission.** Vulnerability checks are intrusiveness level 3, a separate per-project opt-in above
  active probing. Out-of-band interaction servers are disabled (`-ni`), redirects are not followed,
  only HTTP templates run, and `dos`, `fuzz` and `intrusive` tags are excluded by default.
- **Findings.** Stored in `vulnerabilities` (one row per host, template, matcher and location), opened
  when first reported and resolved only after the project's "inactive after N misses" count of
  completed checks without them. Vulnerability events are never treated as baseline.
- **Notifications.** A per-channel severity threshold (`vuln_min_severity`, default medium, or off)
  governs vulnerability events independently of the event-type selection. A new-subdomain alert
  carries that host's whole report, and those findings are not listed twice.

## Status of earlier records after Milestone 2
ADR-0002 (queue), 0003 (scheduler in the API process), 0004 (asset model; observations are not yet
partitioned), 0005 (envelope encryption), 0006 (worker-only egress plus the dial-time network policy in
`internal/notify/netpolicy.go`), 0008 (intrusiveness levels 0 and 1 in use), 0009 (tools compiled from
pinned source) are **implemented**. ADR-0010 (generated API code) is still not implemented. ADR-0011 and
ADR-0012 remain provisional pending the owner's confirmation; the master key now follows ADR-0011.

## ADR-0018 — Vulnerability assessment as a managed function, not a tool run (2026-12-07)
- **Policy, not flags.** Which templates run is a *policy* (severities, required tags, excluded tags,
  individually disabled templates), global by default and overridable per project. Only HTTP templates
  run; code, headless, file and network templates are never loaded. Templates tagged `dos`, `fuzz` or
  `intrusive` are excluded whatever the lists say, unless an administrator allows them globally; a
  project cannot. Every value is validated before it reaches the command line, and template IDs go
  through a file, not an argument.
- **Targets come from the inventory.** The check uses the web addresses the HTTP probe recorded for
  verified in-scope hostnames. A host that is an alias (CNAME) of a name outside the scope, and is not
  behind a recognised CDN/WAF, is third-party hosting and is skipped unless explicitly allowed.
- **Coverage is data.** Every in-scope host records whether it was checked, interrupted or skipped and
  why (`host_profiles.vuln_*`); a prerequisite that did not complete (the HTTP probe) is stated in the
  execution and makes the scan partially completed. Absence of findings is never shown without it.
- **Reproducibility and history.** A finding stores the template and engine versions that produced it;
  `vulnerability_sightings` keeps every scan that reported it.
- **Catalogue.** A worker parses the installed templates after each update into `nuclei_templates`
  (the API server has no templates on disk). Template files are untrusted input: parsed with size
  limits, never executed. `nuclei_state` is the single record of versions and update results; manual
  and periodic updates are requested through it and performed by a worker.
- **Triage.** `accepted_risk` and `false_positive` are a person's audited decision with a mandatory
  note; such findings stay recorded and checked but are neither counted as open nor announced again.
- **Known consequence.** Narrowing the policy makes findings of the excluded templates count as
  "not reported" and they resolve after the usual number of checks.

## ADR-0019 — Telegram recipients are collected from the bot's updates, by a worker, with approval by default
**Status.** Provisional (owner request of 2026-12-07: "send the message to all users which are on that
bot and show in the web app which Telegram IDs are getting the messages").
**Context.** A Telegram channel had one hand-typed chat ID. The owner wants everyone who uses the bot to
receive the messages and wants to see who they are. The Bot API has no "list my users" call: a bot only
learns about a person when that person writes to it.
**Alternatives.** (a) Keep typing chat IDs, several per channel: no discovery of who is "on the bot".
(b) A Telegram webhook into the API: needs a public HTTPS endpoint, which this product deliberately does
not have (UI on loopback), and would make the API process handle Internet input. (c) Long polling from a
dedicated bot process: one more container for a few requests a minute. (d) Short polling (`getUpdates`,
no wait) from the existing workers.
**Decision.** (d). A channel with `config.subscribers = true` is polled by a worker every 5 s under a
database lease (`tg_poll_lease`), because Telegram allows one reader per bot. `/start` in a private chat,
or adding the bot to a group, creates a row in `telegram_subscribers`; `/stop`, blocking the bot or a 403
on sending ends it. A delivery goes to the configured chat (now optional) and to every `active`
subscriber, and `notification_delivery_recipients` records each recipient's outcome. New subscribers are
`pending` until an operator approves them in the web interface, unless the channel sets `auto_approve`.
**Reasoning.** Outbound network I/O stays in workers (ADR-0006) and nothing new listens on the network.
Approval is the default because a bot's user name is public: without it, any Telegram user who finds the
bot would receive the installation's findings, including vulnerabilities. Recording recipients per
delivery makes retries safe (nobody gets a message twice) and answers "who got this".
**Trade-offs.** Polling costs one small request per channel every 5 s and reacts with that delay. Reading
updates confirms them, so a bot must not be shared with another program, and two channels cannot collect
subscribers from the same bot (refused by the API). A blocked user is noticed at the next send or when
Telegram reports the block. Messages are sent one by one (about 15 a second); a delivery spends at most
60 s per attempt on its recipients and continues in the next attempt.
**Consequences.** Text arriving from Telegram (names, user names) is untrusted: control and formatting
characters are stripped, length is bounded, it is rendered as text. Bot replies are fixed texts and never
echo input or describe the installation. The approval queue is capped at 500 per channel. Telegram is
still not a control surface: the bot understands `/start`, `/stop`, `/help` and `/id` only.
