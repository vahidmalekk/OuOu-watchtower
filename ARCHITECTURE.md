# Watchtower architecture

This document describes Watchtower as it is built. It replaces the design proposal written before
the first line of code; decisions and their history are in [`docs/adr/`](docs/adr/README.md), the
schema is in [`docs/database.md`](docs/database.md).

## 1. Overview

Watchtower finds and watches the internet-facing systems of targets its owner is authorized to
assess, detects what changes, and tells people. It is one Go program that runs in several roles, a
React single-page application, and PostgreSQL.

```
              Browser                                   Telegram, Mattermost, webhooks,
                 |  HTTPS 8443 (8080 redirects)         AI providers, public data sources,
        +--------v---------+                            the targets themselves
        |     frontend     |  nginx: static app,                    ^
        |                  |  TLS, proxy to /api                    |
        +--------+---------+                                        |
                 | edge                                             | egress
        +--------v---------+        data         +------------------+-------+
        |       api        +--------+------------+        worker(s)         |
        | REST, sessions,  |        |            | scans, tool processes,   |
        | scheduler        |   +----v-----+      | notifications, AI calls  |
        +------------------+   | postgres |      +-----------+--------------+
          no route out         +----------+                  | shots
                                                 +-----------v--------------+
                                                 |       screenshot         |
                                                 | headless browser, egress |
                                                 +--------------------------+
```

- **PostgreSQL is the only coordination point.** The API writes rows, workers claim rows. There is
  no message broker and no call between the API and a worker. Workers poll (every 3 s by default).
- **Everything that goes out to the network happens in a worker** (or in the screenshot service for
  page pictures). The API container has no route to the internet. "Test" buttons and AI questions
  are therefore queued by the API and carried out by a worker.
- **One-shot services** `init` (creates missing secrets, never overwrites) and `migrate` (applies
  migrations, creates and grants the application role) run before the API and the worker start.

Compose services: `init`, `postgres`, `migrate`, `api`, `worker`, `frontend`, `screenshot`.
Networks: `public` (front end, to publish its ports), `edge` (front end ↔ API), `data` (API and
worker ↔ PostgreSQL), `egress` (worker, screenshot), `shots` (worker ↔ screenshot). Volumes:
`pgdata`, `secrets`, `tooldata`, `tls`. Application containers run as a non-root user with a
read-only root file system, all capabilities dropped and no new privileges.

## 2. The program and its packages

`cmd/watchtower` builds one binary with the subcommands `server`, `worker`, `migrate`,
`healthcheck`, `init-secrets`, `screenshot-agent` and `version`.

| Package (`internal/…`) | What it does |
|---|---|
| `api` | HTTP handlers, authentication and role checks, CSRF, rate limiting, audit entries, the OpenAPI contract test |
| `auth` | Password hashing (Argon2id), tokens, the per-address limiter |
| `config` | Settings from environment and optional file, with validation |
| `scope` | Canonical host names, target and exclusion parsing, the in-scope / out-of-scope / excluded decision for names and addresses |
| `tools` | The tool registry: descriptors and settings schemas, argument builders, output parsers, the process runner, the built-in sources (crt.sh, Wayback Machine, Subdomain Center) |
| `discovery` | The scan: planning, running the steps, storing what is found, change detection, events, the result and its notifications |
| `scansnap` | Saves the state a scan compares with and restores it when a scan has to start again |
| `vhost` | Virtual-host probing |
| `worker` | Claims and leases for scans, delivery of notifications, Telegram updates, AI answers and reviews, tool detection |
| `scheduler` | Queues scans that are due; takes back or fails scans whose worker is gone. Runs inside the API process, one actor per pass through an advisory lock |
| `notify` | Message formats, Telegram cards, the Mattermost, Telegram and webhook senders, the outbound network policy |
| `ai`, `aichat` | Provider descriptions and requests; what a model is told (project summaries, finding reviews) and how its answer is read |
| `secretbox` | Envelope encryption of stored secrets |
| `shots` | The screenshot service and its filtering proxy |
| `limits` | Worker limits that can be changed while running |
| `hostmetrics` | CPU, memory, storage and disk figures of the host |
| `obs` | Logging with redaction, metrics, health |
| `migrate` | Applies migrations and maintains the application role |
| `store` | Connection pool; `store/queries` are the SQL files, `store/db` the code sqlc generates from them |
| `testdb` | Test helpers: throwaway databases, replayed tool output, stand-in services |

The web application is in `web/` (Vite, React, TypeScript, TanStack Router and Query, Tailwind):
`src/routes` has one file per area, `src/components` the shared parts, `src/lib/api.ts` the
hand-written API client and types. It polls; there is no push channel.

## 3. Scope

Scope is decided by `scope.Scope`: `ClassifyHost` and `ClassifyAddr` return in scope, out of scope
or excluded. Targets are root domains, subdomains (with or without what is beneath them), IPv4/IPv6
addresses and ranges; exclusions are names, name patterns, addresses and ranges, and they always win.

- What a scan discovers does not become a target by being discovered: an address a host resolves to,
  an alias target, a name from reverse DNS are recorded with their real scope and are not probed.
  A person can promote a name ("Scan this"), which is audited.
- **One exception, by the owner's decision:** the TLD brute force, off unless a project ticks it,
  adds a domain it finds to the project when that domain sits on exactly the name servers of a
  domain a person entered.
- Each tool has a level: 0 passive (third-party data), 1 DNS, 2 probing (ports, HTTP, virtual
  hosts, screenshots), 3 vulnerability and service checks. A project permits a level; a tool above
  it is not planned.
- A host is probed only when it is in scope, verified in DNS, active, not on an internal address
  (unless internal probing is allowed for the installation) and not on an excluded address.
- Targets on private, loopback, link-local or reserved ranges are refused when they are entered.

## 4. A scan

A scan is the unit of work and of the queue: one row in `scans`, at most one active per project
(a partial unique index). There are no per-module jobs.

1. **Queue.** The scheduler queues a project when its interval is due; a person can start one.
2. **Claim.** A worker claims the scan (`FOR UPDATE SKIP LOCKED`, limits on scans per worker and
   overall) and holds a lease that it renews every few seconds. The same renewal tells it when a
   person asked to cancel.
3. **Save the state before.** Before anything is written, the state the scan will be compared with
   is saved (`scansnap`). If this is a later run of the same scan, that state is put back and what
   the earlier run added is removed.
4. **Steps**, in order: TLD brute force (while planning) → the domains' own name servers → wildcard
   check → subdomain sources in parallel (Subfinder, crt.sh, Subdomain Center, Wayback Machine,
   Amass, DNS brute force) → variations (alterx, AI guesses) → resolution and DNS records →
   confirmation of names that no longer resolve → port scan → reverse DNS of address targets →
   HTTP probe → virtual hosts → screenshots → service scan (Nmap) → Nuclei template update →
   vulnerability checks. Each step is a row in `tool_executions` with its state, counts and the end
   of its error output. A step that fails makes the scan partially completed; the others still run.
5. **Finalize.** The scan's final state, the project's "first scan done" mark and the notifications
   for the scan's events are written in one transaction (a transactional outbox), and the saved
   state is dropped.

**Interrupted scans.** A worker that is shut down hands its scans back without using up an attempt.
A worker that disappears leaves a lease that runs out; the scheduler queues the scan again, up to
the retry limit, and then fails it and restores the state before it, so that the next scan reports
what the lost one found. A scan that runs again always starts from the saved state.

## 5. Evidence and change detection

- Sources are additive: every tool and provider that reported a name is kept with it.
- Passive sources never count against a name. A hostname becomes inactive only after the project's
  number of completed scans in a row in which DNS said "no such name"; a resolver that answers
  nothing at all is a failure, not evidence.
- Guessed names (brute force, variations, AI) count only when they resolve, and not when they only
  match a wildcard answer of the domain or of a zone below it, which is checked by asking for
  made-up names.
- Ports and HTTP: something new is reported at once; a port that is no longer found, or a site that
  no longer answers, is reported after the same number of scans in a row. A scan in which the
  scanner finds nothing anywhere is a scanner failure.
- Findings come from Nuclei and from Nmap checks, are identified by host endpoint, template and
  matcher, and are resolved after repeated completed checks that no longer report them. A person's
  triage (accepted risk, false positive) is kept and such findings are not announced again.
- What a project's first scan finds is its starting point ("baseline"): stored as events, not
  announced unless the project asks for it.
- Every event has a de-duplication key under a unique index, so storing it twice is harmless.

## 6. Notifications

When a scan is finalized each matching channel gets one message for the scan; a Telegram channel
also gets one card per new or changed host, with buttons for its Nuclei and Nmap report. A worker
sends queued messages with growing pauses between attempts (about three hours in total) through the
outbound policy: the destination is checked after DNS resolution at connection time, redirects are
not followed, internal addresses only by an administrator's allow-list.

## 7. Secrets, accounts, audit

- Stored API keys, channel secrets and AI keys are encrypted with a per-secret key that is wrapped
  by the master key (`secrets/master_key`); the ciphertext is bound to its record. The API returns
  hints only.
- Local accounts with Argon2id; opaque sessions stored as hashes in `HttpOnly`, `SameSite=Strict`
  cookies; a CSRF token and an origin check on every state-changing request; API tokens for scripts.
  Three roles for the whole installation: viewer, operator, administrator.
- The audit log is append-only by database grant.

## 8. AI (optional)

Nothing uses AI unless an administrator enables a provider (Claude, OpenRouter, Venice AI, DeepSeek
or a self-hosted Ollama). It then serves the Assistant (questions about one project or all of
them), "Check with AI" on findings and service scans, and subdomain guesses in scans. A model only
gets text and only returns text: it has no tools. Text from scanned systems is passed inside a
marked block as data, and answers are rendered as plain text.

## 9. Known gaps

Stated here so that this document does not promise more than exists; details and priorities are in
[`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) and [`ROADMAP.md`](ROADMAP.md):
no retention of history, no metrics for scans or deliveries and none on the worker, polling
instead of push updates, interval schedules only, roles for the whole installation only, storage
of one scan result at a time per host (no raw tool output), one worker as the tested setup.
