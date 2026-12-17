# Open decisions and questions for the owner

> **Status (2026-12-17).** Most of these are settled: the author identity (commits exist), Amass
> (integrated), the first live domain (done), HTTPS (built in), resolvers (the domains' own name
> servers first), raw output (not stored), the chart library (none), crt.sh (its own tool).
> Open questions for the owner are now in `docs/FULL_ENGINEERING_REVIEW.md`, section "Decisions for
> the owner".

## A. Questions that need your answer

**Update 2026-12-07.** Answered by the owner: Q1 (yes), Q2 (loopback, configurable), Q3 (proceed, never
modify or bypass the sensors), Q4 (local repository; author identity still needed: an e-mail was given,
no name), Q6 (**Apache-2.0**), Q7 (defer Amass), Q14 (keep the name, distinct identifiers).
Taken provisionally in Phase 1 and awaiting confirmation: Q5, Q9, Q13 (as recommended).
Still open: Q4 (author name), Q8, Q10, Q11, Q12 and the new questions below.

| # | New question | Recommendation |
|---|---|---|
| Q15 | OpenAPI code generation (ADR-0010) was not adopted in Phase 1. Adopt `oapi-codegen` now, before Phase 2 adds many endpoints, or keep hand-written handlers with the contract test? | Adopt it at the start of Phase 2 |
| Q16 | Git author name for commits (e-mail on file)? | — |
| Q17 | Should the PostgreSQL owner be a non-superuser role (extra hardening, slightly more setup code)? | Yes, in Phase 8 |

| Q18 | Which domain may be used for the first live run, and which real Mattermost/Telegram destination? | A domain you own; needed for Milestone 3 item 1 |
| Q19 | Confirm ADR-0013 (one scan per project run, interval schedules per project) and ADR-0014 (one notification digest per scan) | Keep both; add per-module schedules and cron in Milestone 3 |

**Update after Milestone 2 (2026-12-07).** Q7 holds (Amass still deferred). Q8 is implemented as
recommended (DNS resolution is level 1, a project can be passive-only). Q12 is implemented for
notification destinations (allow-list in `.env`); internal *targets* are still refused. Decisions D1, D2,
D3, D5, D7, D9 and D12 were settled in code — see ADR-0013 to ADR-0016 and `docs/PROGRESS.md`.

Original list:

Blocking for Phase 1 are marked **(blocks P1)**. Each has a recommendation; "agreed" is a sufficient reply.

| # | Question | Recommendation |
|---|---|---|
| Q1 **(blocks P1)** | The host has Docker Engine but no Compose plugin and no Buildx. May I install `docker-compose-plugin` and `docker-buildx-plugin` (host-level packages)? | Yes — nothing else on the host is touched |
| Q2 **(blocks P1)** | How should the UI be reached on this server? It has a public IP. | Bind to `127.0.0.1:8080` and use an SSH tunnel during development; add TLS via reverse proxy when you want it public |
| Q3 **(blocks P1)** | The development host runs runtime security sensors (one with enforcement). Watchtower will spawn tool subprocesses and make many DNS/HTTPS requests, which may raise alerts or be blocked. Is that acceptable, and is anything enforced that I should know about? | Proceed; I will report any interference rather than work around it |
| Q4 **(blocks P1)** | Git: initialise the repository now with commits per phase? Under which author name/e-mail, and is there a remote (GitHub organisation/repository name) to push to? | Local repository now, Conventional Commits, remote when you provide one |
| Q5 | First-run secrets: auto-generate the master key, database password and setup token into a dedicated volume when none are supplied (zero-step install), or require the operator to provide them? | Auto-generate, with a prominent backup warning; external Docker secrets always override |
| Q6 | Licence. Options: Apache-2.0 (permissive, patent grant, easiest enterprise adoption), MIT (simplest), AGPL-3.0 (forces hosted modifications to be shared). Bundled tools are MIT (Subfinder, dnsx), compatible with all three. | Your decision; Apache-2.0 if you want broad adoption, AGPL-3.0 if you want to prevent closed hosted forks. No `LICENSE` file until you choose |
| Q7 | Amass in the first release? | Defer; add after release as the first extra adapter |
| Q8 | Is DNS resolution allowed in a "passive-only" project? Resolution sends ordinary queries that reach the target's nameservers. | Model it as intrusiveness level 1, allowed by default, with a per-project switch to forbid it (strictly passive) |
| Q9 | Roles: is `admin` / `operator` / `viewer` plus per-project membership enough for v1? | Yes |
| Q10 | Default retention: raw output 14 days, observations 90 days, jobs 180 days, events and audit logs kept. | Agreed defaults, all configurable |
| Q11 | Which domain(s) do you authorise for the live verification run in Phase 5? | A domain you own; until then only fixtures and a local test zone are used |
| Q12 | Should internal (RFC 1918) targets and internal notification destinations (for example a self-hosted Mattermost on a private address) be possible? | Off by default; administrator setting with an explicit allow-list |
| Q13 | Keep `watchtower-frontend` as a separate nginx container (as proposed) or embed the SPA in the API binary (one container fewer)? | Keep nginx: it is the only published service and carries the security headers |
| Q14 | Product name: "Watchtower" is also the name of a widely used Docker image-update tool (`containrrr/watchtower`). Image and repository names will collide in searches. | Keep the name if you wish; use a distinct image namespace. Your call |

## B. Unresolved architectural decisions (to settle in the named phase)

| # | Decision | Options | Leaning | Settle by |
|---|---|---|---|---|
| D1 | Queue implementation | purpose-built vs. River | purpose-built (ADR-0002) — revisit if it exceeds a few hundred lines of subtle code | P3 |
| D2 | `dns-resolve` and `dns-monitor` as two modules or one with two schedules | two / one | two thin modules over one resolver component | P5 |
| D3 | DNS records as generic assets vs. a dedicated table | generic / dedicated | generic; measure in P6 | P6 |
| D4 | Resolver source for dnsx | public resolvers list / system resolver / user-configured | user-configured with a sane default; affects accuracy and rate limits | P5 |
| D5 | Raw output storage | PostgreSQL `bytea` vs. volume files | PostgreSQL while capped and short-lived; files if benchmarks show bloat | P4 |
| D6 | Worker image base | distroless vs. minimal Debian (some tools want CA bundles, `/etc/resolv.conf` behaviour) | distroless `static`/`base`, verified with each tool | P4 |
| D7 | Notification templates | fixed formats with field toggles vs. user-editable templates | restricted templating (Go `text/template` with an allow-listed data model) | P7 |
| D8 | Charts library accessibility | Recharts vs. alternative | decide after the first axe/keyboard review | P6 |
| D9 | Project-scoped vs. global `max_concurrent_*` enforcement cost in the claim query | subquery counts vs. counters table | subquery; benchmark | P3 |
| D10 | Partitioning for `events` / `audit_logs` | none / monthly | none until measured | P8 |
| D11 | Router: TanStack Router vs. React Router | — | TanStack Router | P1 |
| D12 | CT adapter beyond crt.sh (direct log access, other aggregators) | — | crt.sh only for v1; Subfinder also covers CT sources | P5 |
