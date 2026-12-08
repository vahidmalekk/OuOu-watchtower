# Watchtower architecture

Status: **proposed (Phase 0)** — nothing in this document is implemented yet.

## 1. System overview

Watchtower continuously discovers and tracks the external assets of explicitly authorized targets,
detects changes, and notifies people about them. It is one Go codebase producing one binary that runs in
different roles, a React single-page application, and PostgreSQL.

```
                 Browser                CLI / API clients
                    |                         |
            +-------v-------------------------v-------+
            |  watchtower-frontend (nginx, static SPA |   only published port
            |  + reverse proxy to /api)               |
            +-------------------+---------------------+
                                |
            +-------------------v---------------------+
            |  watchtower-api                         |   no outbound internet
            |  REST, auth, SSE, scheduler (leader)    |
            +-------------------+---------------------+
                                |
            +-------------------v---------------------+
            |  watchtower-postgres                    |   state, queue, outbox
            +-------------------^---------------------+
                                |
            +-------------------+---------------------+
            |  watchtower-worker  (1..N containers)   |   only component with egress
            |  job runner, tool subprocesses,         |
            |  notification dispatcher                |
            +-----------------------------------------+
```

PostgreSQL is the only coordination point. API and workers never talk to each other directly: the API
writes rows, workers claim rows, `LISTEN/NOTIFY` wakes both sides up. This is what makes extra worker
containers (and later, remote workers) possible without a redesign.

## 2. Components

| Component | Package | Responsibility |
|---|---|---|
| Project Manager | `internal/project` | Project lifecycle, settings, per-project module/tool selection |
| Scope Manager | `internal/scope` | Target validation, scope rules, the single `Authorize` decision point |
| Configuration Manager | `internal/config` | File + environment configuration, validation, defaults |
| Scheduler | `internal/scheduler` | Turns schedules into scans; reaps expired leases; retention tasks. One leader at a time |
| Persistent Job Queue | `internal/queue` | Enqueue, transactional claim, lease, retry, cancel |
| Worker Manager | `internal/worker` | Worker registration, heartbeat, slot and resource accounting, shutdown |
| Tool Registry | `internal/tools` | Adapter registration, detection, health, config schemas, statistics |
| Tool Execution Engine | `internal/tools/exec` | Sandboxed subprocess execution, timeouts, streaming, redaction |
| Discovery Module Manager | `internal/modules` | Module registration, dependency ordering, run orchestration |
| Result Normalization Engine | `internal/normalize` | Raw finding → validated canonical observation |
| Asset Inventory | `internal/inventory` | Canonical assets, sources, upsert, query |
| Asset Relationship Manager | `internal/inventory` | Typed edges between assets |
| Change Detection Engine | `internal/changes` | Diff observed state against stored state; inactivity policy |
| Event Engine | `internal/events` | Persist deduplicated events; fan out to outbox and live stream |
| Notification Engine | `internal/notify` | Provider interface, filtering, templates, batching, delivery with retry |
| Credential Manager | `internal/credentials` | Envelope encryption, provider catalogue, validation, injection |
| REST API | `internal/api` | HTTP handlers generated from OpenAPI, authn/authz, rate limiting, SSE |
| CLI | `cmd/watchtower` | Server roles and an API client (Cobra) |
| Web Dashboard | `web/` | React SPA |
| Audit Logging | `internal/audit` | Append-only record of security-relevant actions |
| Metrics and Health | `internal/obs` | Prometheus metrics, `/healthz`, `/readyz`, slog setup |

Dependency direction (no cycles):

```
cmd -> api, worker, scheduler
api, worker, scheduler -> project, scope, queue, modules, tools, normalize, inventory, changes, events, notify, credentials, audit
all of the above -> domain (types + interfaces), store (sqlc queries behind domain interfaces)
domain -> standard library only
```

## 3. Execution flow

```
UI / CLI / REST  ->  Project Manager  ->  Scheduler  ->  Job Queue  ->  Worker
   ->  Module  ->  Tool adapters  ->  Normalization  ->  Scope validation
   ->  Asset Inventory  ->  Change Detection  ->  Event Engine  ->  Notification Engine
```

Concretely, for one scheduled run:

1. Scheduler leader sees schedule `S` is due. In one transaction it creates a **scan** and one **job** per
   module in the schedule, and advances `next_run_at`. A partial unique index refuses a second active
   scan for the same schedule, so overlap is impossible rather than merely unlikely.
2. Jobs with no unmet dependency are `QUEUED`; the rest are `PENDING` until their upstream job finishes.
3. A worker claims a job (`FOR UPDATE SKIP LOCKED`), takes a lease, and starts the module.
4. The module asks the engine to run its enabled tools, concurrently up to the per-job limit. Each run is a
   **tool execution** row with its own state.
5. Tool stdout is streamed line by line: adapter parser → normalizer → scope classifier → batch writer.
   Nothing buffers a whole output in memory.
6. The batch writer upserts assets, sources and relationships, and appends observations.
7. When the job's tools are done, change detection runs for that job's coverage and writes events and
   notification outbox rows in the same transaction as the state change.
8. The notification dispatcher (in a worker) delivers outbox rows independently. A delivery failure never
   changes a job's state.

## 4. Repository structure

```
watchtower/
├── cmd/watchtower/            # main: server, worker, migrate, healthcheck, init-secrets, client commands
├── internal/
│   ├── domain/                # entities, enums, interfaces, errors (no internal imports)
│   ├── config/
│   ├── store/                 # sqlc output + repository implementations
│   │   └── queries/           # *.sql
│   ├── api/                   # handlers, middleware, sse, generated server stubs
│   ├── auth/                  # passwords, sessions, tokens, rbac
│   ├── project/  scope/
│   ├── scheduler/  queue/  worker/
│   ├── modules/               # manager + one sub-package per module
│   │   ├── subdomainenum/  dnsresolve/  dnsmonitor/
│   ├── tools/                 # registry + exec engine + one sub-package per adapter
│   │   ├── exec/  subfinder/  dnsx/  crtsh/
│   ├── normalize/  inventory/  changes/  events/
│   ├── notify/                # engine + mattermost/ telegram/ webhook/
│   ├── credentials/  audit/  obs/
│   └── netpolicy/             # outbound dial policy (SSRF guard)
├── migrations/                # 0001_init.sql ...
├── api/openapi.yaml
├── web/                       # Vite + React + TypeScript
│   └── src/{app,routes,features,components/ui,lib,styles}
├── deploy/
│   ├── docker/                # Dockerfile.api, Dockerfile.worker, Dockerfile.frontend, nginx.conf
│   └── config/watchtower.example.yaml
├── test/                      # integration, e2e (Playwright), fixtures, bench
├── docs/                      # adr/, guides, PROGRESS.md
├── .github/workflows/
├── docker-compose.yml  .env.example  Makefile
└── README.md CLAUDE.md ARCHITECTURE.md ROADMAP.md CHANGELOG.md CONTRIBUTING.md SECURITY.md CODE_OF_CONDUCT.md
```

## 5. Scope model

Scope is evaluated in one place, `scope.Classify(project, asset) -> in_scope | out_of_scope | excluded`,
and one gate, `scope.Authorize(project, asset, intrusiveness)`, that every tool input passes.

- **Targets** are the authorized seeds: root domain, subdomain, IPv4/IPv6 address, IPv4/IPv6 CIDR.
- **Rules**: a hostname is in scope if it equals, or is a subdomain of, an authorized root domain; a
  subdomain target covers only itself unless "include subdomains" is set. An IP is in scope only if it is
  an authorized address or inside an authorized CIDR. **Exclusions always win.**
- **Discovered ≠ authorized.** An IP that an in-scope host resolves to, a CNAME target on a CDN, an MX
  host at a mail provider, a nameserver at a DNS provider: all are recorded as assets with
  `scope_status = out_of_scope` and linked by a relationship. They are visible, never actively touched.
  Promoting one requires an explicit, audited "add target" action by an authorized user.
- **Intrusiveness levels** rather than a single passive/active bit:
  `0 passive` (third-party data only) · `1 dns` (standard DNS lookups) · `2 probe` (ports, HTTP — future) ·
  `3 intrusive` (vulnerability checks — future). A project sets the maximum level it permits. Each tool
  declares its level. Level ≥ 2 additionally requires the specific input to be in scope.
- **Validation**: IDNA (UTS #46 lookup profile) to ASCII; public-suffix check (a public suffix such as
  `co.uk` is refused as a target); private, loopback, link-local and reserved IP ranges refused unless an
  administrator enables internal targets; maximum scope size enforced (total CIDR addresses, total
  targets). IPv6 CIDRs are never enumerated.
- **Wildcard DNS** is detected per zone before enumeration results are trusted, so a wildcard does not
  create thousands of false "verified" subdomains.

## 6. Discovery module interface

```go
package domain

type ModuleDescriptor struct {
    ID, Name, Description, Version string
    Inputs        []AssetType       // what it consumes
    Outputs       []AssetType       // what it emits
    Tools         []ToolID          // adapters it can use (any non-empty enabled subset is enough)
    DependsOn     []ModuleID        // must complete earlier in the same scan when both are scheduled
    Intrusiveness Intrusiveness
    Resources     ResourceHint      // CPU weight, memory estimate, IO-bound flag
    Scheduling    SchedulingSupport // min interval, manual-only, etc.
    ConfigSchema  json.RawMessage   // JSON Schema for module options
}

type Module interface {
    Descriptor() ModuleDescriptor
    Health(ctx context.Context, env HealthEnv) ModuleHealth // e.g. "no enabled tool installed"
    Run(ctx context.Context, rc RunContext) error
}

// RunContext is everything a module may touch. It cannot reach the database, HTTP layer or notifiers.
type RunContext interface {
    Project() ProjectView                         // read-only settings and limits
    Inputs(types ...AssetType) iter.Seq2[Asset, error] // already scope-authorized for this module
    Tools() []ResolvedTool                        // enabled ∩ installed ∩ healthy, config + secrets bound
    Execute(ctx context.Context, t ResolvedTool, in ToolInput) ToolResult // via the execution engine
    Emit(RawFinding) error                        // blocks when downstream is slow (backpressure)
    Progress(ProgressUpdate)
    Logger() *slog.Logger
}
```

A module is a small orchestrator: choose tools, shape inputs, call `Execute` (concurrently where
independent), and stop. It does not parse, normalize, write to the database or decide scope. Adding a
module is: one package, one `Register` call, optional migrations for new asset types. Scheduler, queue,
API and UI are driven by descriptors and need no change.

Initial modules:

| ID | Consumes | Emits | Tools | Level |
|---|---|---|---|---|
| `subdomain-enum` | root_domain | subdomain | subfinder, crtsh | 0 |
| `dns-resolve` | subdomain, root_domain | dns_record, ip_address (+ verification) | dnsx | 1 |
| `dns-monitor` | subdomain, root_domain (verified) | dns_record changes | dnsx | 1 |

`dns-resolve` and `dns-monitor` share one resolver component; they differ in input selection, record types
and schedule. Whether they stay two modules or become one module with two schedules is an open decision.

## 7. Tool adapter interface

```go
type ToolDescriptor struct {
    ID, Name, Category, Description string
    Kind             ToolKind      // subprocess | native
    Intrusiveness    Intrusiveness
    SupportsAPIKeys  bool
    OutputFormat     string        // jsonl | json | text
    DefaultTimeout   time.Duration
    Providers        []ProviderRef // credential providers this tool can use
    ConfigSchema     json.RawMessage
    Homepage, DocsURL, License string
    PinnedVersion    string        // version the adapter was written and tested against
}

type Tool interface {
    Descriptor() ToolDescriptor
    Detect(ctx context.Context) Installation // found?, version, path, error
    Parse(ctx context.Context, r io.Reader, emit func(RawFinding) error) error // streaming, bounded lines
}

type SubprocessTool interface {
    Tool
    // Build returns a fully specified invocation. No shell is involved at any point.
    Build(in ToolInput, cfg ValidatedConfig, secrets SecretBundle) (Invocation, error)
}

type Invocation struct {
    Path  string            // absolute path resolved from an allow-list, never from user input
    Args  []string          // every element produced by adapter code from validated values
    Env   map[string]string // complete environment; nothing is inherited
    Files []TempFile        // e.g. provider config, mode 0600, in a per-execution tmpfs directory
    Stdin io.Reader         // target lists go here, not in argv
}

type NativeTool interface { // in-process tools: e.g. a CT log HTTP client
    Tool
    Execute(ctx context.Context, in ToolInput, cfg ValidatedConfig, secrets SecretBundle,
        emit func(RawFinding) error) error
}

type Tester interface { Test(ctx context.Context, cfg ValidatedConfig, secrets SecretBundle) error }
```

Execution engine guarantees: own process group, hard timeout, SIGTERM then SIGKILL after a grace period,
minimal environment, private working directory removed afterwards, stdout line-length and total-size
caps, stderr kept as a bounded ring buffer and passed through the redactor before storage, exit status
and resource usage recorded on the tool-execution row.

Tool configuration through the UI is limited to the fields in `ConfigSchema` (enumerations, bounded
numbers, validated hostnames). There is no free-form "extra arguments" field.

### Initial tool evaluation

Versions and licences were read from the GitHub API on 2026-12-07 from the development host.

| Tool | Latest release | Licence | linux/amd64 + arm64 | Decision |
|---|---|---|---|---|
| Subfinder | v2.17.0 (2026-10-08) | MIT | both published | **Include.** Passive, JSON Lines output, provider keys via config file |
| dnsx | v1.3.1 (2026-08-31) | MIT | both published | **Include.** Bulk resolution, JSON output, list input on stdin |
| crt.sh (Certificate Transparency) | web service | n/a (service) | n/a | **Include as native adapter**, marked best-effort: the service is rate-limited and frequently slow |
| Amass | v5.1.3 (2026-10-25) | reported as "NOASSERTION" by GitHub — must be read manually | amd64, arm64 published | **Defer.** See below |

Amass: recent major versions changed its execution and data model substantially compared with the v3
command most integrations were written for; it is also the heaviest of the candidates, which matters on
a 2-vCPU host. Its exact v5 command-line and output contract must be verified against the binary before
an adapter is written. Recommendation: ship without it, add it as the first "extra adapter" to prove the
adapter guide. Exact flags for Subfinder and dnsx will likewise be verified against the pinned binaries
in Phase 4 — the adapters are written against observed behaviour, not memory.

Tools are compiled from source at pinned tags in the worker image's build stage (`go install …@vX.Y.Z`),
which gives identical behaviour on amd64 and arm64 and checksum verification through the Go module
checksum database.

## 8. Normalized observation schema (v1.0, proposed)

Two shapes. An adapter emits a **RawFinding** (tool-agnostic but unvalidated); the normalization engine
turns it into an **Observation** or rejects it with a counted, logged reason.

```json
{
  "schema_version": "1.0",
  "observation_id": "0193a1f2-…(uuidv7)",
  "project_id": "uuid",
  "scan_id": "uuid",
  "job_id": "uuid",
  "tool_execution_id": "uuid",
  "asset_type": "subdomain",
  "asset_value": "api.example.com",
  "root_domain": "example.com",
  "source": {
    "module": "subdomain-enum",
    "tool": "subfinder",
    "tool_version": "2.17.0",
    "provider": "crtsh"
  },
  "observed_at": "2026-12-07T08:00:00Z",
  "scope_status": "in_scope",
  "verification_status": "unverified",
  "relations": [
    { "type": "subdomain_of", "asset_type": "root_domain", "asset_value": "example.com" }
  ],
  "attributes": {},
  "evidence_reference": { "raw_output_id": "uuid", "line": 1042 }
}
```

Rules:

- `asset_type` ∈ `root_domain | subdomain | ip_address | cidr | dns_record` in v1; the enum is extensible.
- Canonical values: hostnames lower-case, no trailing dot, IDNA-ASCII (`xn--…`); a leading `*.` is
  stripped and recorded as `attributes.wildcard = true`; IPv4 dotted-quad without leading zeros; IPv6
  RFC 5952; IPv4-mapped IPv6 unmapped; CIDR with network address and prefix; DNS record value is
  `name TYPE rdata` with type-specific rdata canonicalization.
- `root_domain` is derived with the public suffix list, never trusted from the tool.
- `observed_at` is UTC; if a tool gives none, the engine uses the read time.
- `scope_status` and `verification_status` are set by Watchtower, never by an adapter.
- `attributes` is validated against a per-asset-type schema. Unknown fields from a tool are kept under
  `attributes.extra` only if they are scalars within a size limit; everything else is dropped and counted.
- Malformed lines do not stop a run: they increment `rejected` on the tool execution with a sample of
  reasons, and a run whose rejection ratio passes a threshold is marked `PARTIALLY_COMPLETED`.
- In-scan duplicates are collapsed on `(asset_type, asset_value, tool, provider)`; cross-tool duplicates
  become one asset with several source rows. Attribution is additive and never overwritten.
- Raw output is stored separately (compressed, size-capped, retention-configurable, redacted for known
  secret patterns and for the exact secret values injected into that execution) and referenced by
  `evidence_reference`.
- Schema changes: additive changes bump the minor version; breaking changes bump the major version and
  ship with a reader for the previous major.

## 9. Scheduler, queue and workers

**Hierarchy:** `schedule` → `scan` (one triggered run for a project, manual or scheduled) → `job` (one
module in that scan; the queue unit) → `tool_execution` (one tool invocation).

**Job states:** `PENDING` (waiting on a dependency or start time) → `QUEUED` → `RUNNING` →
`COMPLETED | PARTIALLY_COMPLETED | FAILED | CANCELLED | TIMED_OUT`. A scan's state is derived from its jobs.

**Scheduling.** Schedules are rows: interval (seconds, with presets 1h/6h/12h/24h/48h/1w and custom),
cron expression (5-field, evaluated in the project's time zone), or manual-only. `next_run_at` is stored,
so "next execution" in the UI is a column read and survives restarts. The scheduler loop runs in the API
process but only the holder of a PostgreSQL advisory lock acts, so several API replicas are safe. Missed
runs (downtime) follow the schedule's policy: `run_once` (default; one catch-up run) or `skip`.

**Claiming.** One statement selects the best `QUEUED` job (`priority`, then `queued_at`) with
`FOR UPDATE SKIP LOCKED`, filtered by per-project and global running limits, and sets `RUNNING`,
`worker_id`, `lease_expires_at`, `attempt = attempt + 1`. Workers renew the lease on a heartbeat. The
scheduler leader requeues jobs whose lease expired (worker died) until `max_attempts`, then fails them.
Workers wake on `NOTIFY` and also poll, so a lost notification only costs latency.

**Idempotency.** Asset upserts, source upserts and event inserts are keyed (unique constraints +
`ON CONFLICT`), so a job retried after a crash converges instead of duplicating.

**Concurrency model.** One Go process per worker container; scale by adding containers
(`docker compose up -d --scale watchtower-worker=N`). Inside a process:

- goroutines for I/O-bound work (HTTP, DNS, database);
- one OS subprocess per external tool run — this is where additional CPU cores are actually used;
- a weighted semaphore over declared tool resource hints, so two memory-heavy tools do not run together
  on a small host while several light I/O-bound ones can;
- `max_workers: auto` derives slots from the cgroup CPU quota and memory limit (not host totals).

```yaml
workers:
  max_workers: auto              # job slots per worker process
  max_concurrent_projects: 4     # enforced in the claim query, cluster-wide
  max_concurrent_jobs: 8         # cluster-wide
  max_concurrent_tools_per_job: 4
  job_timeout: 30m
  tool_timeout_default: 10m
  lease_duration: 60s
  heartbeat_interval: 15s
  max_attempts: 3
  shutdown_timeout: 60s
```

**Backpressure.** Bounded channels between parser, normalizer and batch writer (a slow database slows the
reader, which slows the tool through its pipe); the scheduler does not stack scans behind an active one;
per-project queued-job cap; per-project token-bucket rate limits handed to tools that support a rate flag.

**Cancellation and shutdown.** Cancel sets `cancel_requested`; the owning worker learns via `NOTIFY` or
its next heartbeat, cancels the context, and the engine terminates process groups. On SIGTERM a worker
stops claiming, waits up to `shutdown_timeout`, then cancels what is left and returns those jobs to
`QUEUED` without consuming an attempt.

**Live progress.** Workers update job and tool-execution rows and `NOTIFY` with IDs only. The API holds
one listening connection and fans out to browsers over Server-Sent Events; clients refetch the changed
resource. No state lives in the API process.

## 10. Change detection

- Assets are upserted on `(project_id, type, value)`. New row → `ASSET_DISCOVERED`. Row that was
  `inactive` → `ASSET_REDISCOVERED`. Verification transition → `ASSET_VERIFIED`.
- **Passive absence is not disappearance.** Passive sources are cumulative databases; an asset missing
  from one passive run means nothing. Host liveness is decided by DNS: a host is a candidate for
  `inactive` only on an authoritative negative answer (NXDOMAIN / NODATA), never on SERVFAIL, timeout or
  refusal.
- **Inactivity policy** (per project, configurable): `N` consecutive negative checks (default 3) **and** a
  minimum elapsed time (default 72 h), counted only in jobs that ended `COMPLETED` and whose tool set
  covered that asset. Failed, partial, cancelled, timed-out and rate-limited runs never advance the
  counter. Disabling a tool removes its coverage; it does not turn into misses.
- DNS: the record set per `(name, type)` from a complete resolution is diffed against stored active
  records → `DNS_RECORD_ADDED`, `DNS_RECORD_REMOVED`, or `DNS_RECORD_CHANGED` when one value replaced
  another in the same set; a change in a host's A/AAAA set also yields `IP_ADDRESS_CHANGED`. Removal uses
  the same consecutive-check policy to absorb round-robin and geo-DNS variation.
- **Baseline.** The first completed run of a module in a project is flagged baseline. Its events are
  stored with `baseline = true` and are not notified unless the project opts in.
- Every event carries a `dedup_key` (hash of project, type, asset, and state transition) under a unique
  index: re-processing produces no second event and no second notification.

## 11. Credential management

- **Envelope encryption.** Each secret is encrypted with its own random data key (AES-256-GCM); the data
  key is wrapped by the master key. Associated data binds ciphertext to credential ID and provider, so a
  ciphertext cannot be swapped between rows. `key_version` allows master-key rotation by re-wrapping data
  keys only (`watchtower keys rotate`).
- **Master key** comes from `WATCHTOWER_MASTER_KEY_FILE` (Docker secret or mounted file) or
  `WATCHTOWER_MASTER_KEY`. For the zero-step first run, an init step generates one into a dedicated
  secrets volume if none is supplied (open decision Q5). Losing the key means losing stored credentials —
  by design; backup instructions say so prominently.
- **API surface.** Write-only secret fields. Reads return metadata: provider, scope (global or project),
  label, last four characters, created/rotated/expires, validation status. Exports never include secrets.
- **Provider catalogue** is data shipped with each adapter (fields, whether optional, docs URL, rate-limit
  notes) and generated from what the pinned tool version actually supports — for Subfinder, from its own
  source list — not hand-invented.
- **Resolution order at run time:** project credential → global credential; several keys for one provider
  are all passed where the tool supports multiple keys.
- **Injection.** Decryption happens in the worker, just before execution. Secrets go into a 0600 file in
  a per-execution tmpfs directory or into the child's environment, never argv. The exact values are
  registered with the log/raw-output redactor for that execution.
- **Validation** only where a provider documents a cheap authenticated endpoint; otherwise status is
  "not validated", not a guess. Validation runs in a worker (outbound policy applies).
- Access: administrators manage global credentials; project credentials need project-admin rights; every
  create, rotate, delete and use is audited (use: which job, not the value).

## 12. Authentication and authorization

- Local accounts; passwords hashed with Argon2id; minimum length and breached-pattern checks, no
  composition rules.
- Browser sessions: random opaque token, stored hashed, in an `HttpOnly`, `SameSite=Strict` cookie
  (`Secure` whenever the public URL is HTTPS); idle and absolute timeouts; server-side revocation.
- CSRF: SameSite plus a required custom header on state-changing requests, plus Origin checking.
- API tokens for CLI/automation: prefixed, shown once, stored hashed, scoped, expirable.
- Roles: `admin`, `operator`, `viewer` globally, plus per-project membership roles. Authorization is one
  middleware + one policy function, deny by default.
- First run: the API refuses everything except `/setup` until an administrator exists; `/setup` needs a
  one-time token written to the API log and a file in the secrets volume. No default credentials exist.
- Login throttling per account and per address; generic failure messages; all auth events audited.
- OIDC later: an `identities` table (user, issuer, subject) is in the schema from the start.

## 13. Docker deployment

| Service | Image base | Notes |
|---|---|---|
| `watchtower-init` | api image | One-shot. Creates missing secrets (database password, master key, setup token) in the secrets volume |
| `watchtower-postgres` | official `postgres`, pinned | Internal network only; data volume; password from secret file |
| `watchtower-migrate` | api image | One-shot `watchtower migrate up` under an advisory lock |
| `watchtower-api` | distroless static, non-root | REST, SSE, scheduler leader. No route to the internet |
| `watchtower-worker` | distroless/minimal, non-root, + pinned tool binaries | Scalable. Only service on the egress network |
| `watchtower-frontend` | `nginx-unprivileged`, pinned | Static SPA, security headers, proxy to API. Publishes `127.0.0.1:8080` by default |

The scheduler is **not** a separate service: it is a leader-elected loop inside the API process. One less
container; still safe with several API replicas; can be split out later with a flag.

All application containers: read-only root filesystem, `tmpfs` for scratch, `cap_drop: [ALL]`,
`no-new-privileges`, CPU/memory limits, health checks (`watchtower healthcheck`, since distroless has no
shell), `restart: unless-stopped`, `stop_grace_period` longer than `shutdown_timeout`. No privileged
mode, no Docker socket. Networks: `edge` (frontend↔api), `data` (internal; api/worker↔postgres), `egress`
(worker only). Multi-architecture images (amd64, arm64) are built with Buildx in CI.

Install experience: `git clone … && cd watchtower && docker compose up -d`, open `http://localhost:8080`,
complete setup with the one-time token from `docker compose logs watchtower-api`.

## 14. Observability

`log/slog` JSON to stdout with the standard ID fields and a redacting handler. Prometheus metrics on a
separate internal listener for API and workers (queue depth, running/completed/failed jobs, job and tool
duration histograms, tool failures, observations processed/rejected, assets discovered, events,
notification deliveries/failures, pgx pool statistics, Go runtime). `/healthz` (process alive) and
`/readyz` (database reachable, migrations current). Audit and security events share one structured shape
so they can be shipped to a SIEM later.

## 15. Future extensibility

| Future capability | How it plugs in |
|---|---|
| Ports, services, HTTP, technologies, screenshots, paths | New modules + adapters at intrusiveness 2; new `asset_type` values and relationship types; inputs gated by `scope.Authorize` |
| Certificates | New module; `certificate` asset type linked to hosts |
| Vulnerabilities and lifecycle | A `findings` table keyed to assets with its own state machine; reuses events and notifications |
| Risk scoring | A derived attribute computed by a post-processing step subscribed to events |
| Distributed workers | Same claim protocol; today workers need database access, a later worker API can replace that for remote sites |
| Custom adapters/modules | Compiled-in Go packages following the guides; out-of-process plugins only if demand appears |
| SIEM / external integrations | New notification-style sinks on the event outbox |
| Enterprise auth | OIDC through the `identities` table |
| Analytical storage | `ObservationStore` interface; PostgreSQL partitions now, ClickHouse if measurements justify it |
| Reporting | Read-only queries over assets/events; export endpoints |

## 16. Critical review of this design

| Concern | Why it matters | Mitigation / honest status |
|---|---|---|
| PostgreSQL is queue, store and pub/sub | One component to fail or saturate | Appropriate at this scale; queue tables are small; benchmarks in Phase 3 and 8 decide if anything else is needed |
| Observation volume | Per-scan history grows linearly with assets × sources × scans | Monthly partitions, retention by dropping partitions, attribution kept permanently in a compact `asset_sources` table |
| Generic asset table with JSONB attributes | Flexible but weaker typing and harder indexing than per-type tables | Per-type JSON Schema validation; expression indexes when a query needs one; revisit if DNS records dominate |
| Workers need direct database access | Remote/untrusted workers are not possible yet | Accepted for v1; documented path to a worker API |
| Scheduler inside the API | API restart briefly pauses scheduling | `next_run_at` is persistent and missed-run policy covers it |
| Inactivity logic is subtle | Wrong logic means false "asset gone" alerts or stale inventory | Conservative defaults, coverage-aware counting, dedicated test matrix |
| `LISTEN/NOTIFY` payload and delivery limits | Notifications can be missed during reconnects | IDs only; every consumer also polls |
| Auto-generated master key on first run | Convenience vs. key sitting on the same host as the data | Separate volume, loud documentation, external secret supported; owner decision Q5 |
| crt.sh reliability | Tool appears "failing" through no fault of the user | Marked best-effort; failures yield `PARTIALLY_COMPLETED`, never asset loss |
| Development host is small and shared | 2 vCPU / 3.8 GiB with eBPF sensors running; benchmarks there are not representative; enforcement policies could kill tool processes | Conservative limits on this host; benchmark results reported with the hardware stated |
| Scope of v1 is large | Nine phases, many surfaces | Strict phase gates; each phase is shippable on its own |
