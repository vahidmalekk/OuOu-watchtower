# Technology stack evaluation

> **Status (2026-12-17).** Several choices listed here were not adopted: there is no generated API
> code (handlers and the TypeScript client are hand-written), no cron library, no shadcn/ui, no
> TanStack Table, React Hook Form, Zod or Recharts, no event stream, no linters or scanners in CI,
> no testcontainers and no Vitest. What is used: `go.mod` and `web/package.json`.

The proposed stack is sound. No replacement is recommended; the table records what was chosen inside
each slot and why. Versions are pinned in Phase 1 against what is current then, not guessed here.

| Slot | Choice | Alternatives considered | Reasoning |
|---|---|---|---|
| Backend | **Go** (current stable; 1.27.x at time of writing) | Rust, Python | Same language as the tools it orchestrates; static binaries suit minimal images; good subprocess and concurrency primitives; cgroup-aware runtime |
| HTTP | standard `net/http` router + `oapi-codegen` strict server | chi, echo, gin, gRPC-gateway | Standard library routing is sufficient; fewer dependencies; handlers generated from the OpenAPI document keep API and spec from drifting |
| Database access | `pgx/v5` + `sqlc` | GORM/ent (ORM), sqlx | Queue claims, upserts and partitioning need exact SQL; `sqlc` gives typed Go from that SQL without runtime reflection |
| Migrations | `goose` (embedded SQL files) | golang-migrate, Atlas, tern | Simple, embeddable in the binary, plain SQL. golang-migrate is an equal choice; nothing depends on the difference |
| Job queue | **Purpose-built on PostgreSQL** (`SKIP LOCKED`, leases) | River, Redis-based queues, NATS | The spec's job states, per-tool executions, per-project limits and coverage semantics are domain logic; an in-house queue is a few hundred lines we fully control. River is the credible alternative (open decision D1) |
| Cron parsing | `robfig/cron/v3` parser only | hand-written | Well-known, small; only the parser is used, not its in-memory scheduler |
| Config | `koanf` (YAML + env) | viper, envconfig | Smaller dependency tree than viper; layered sources |
| CLI | **Cobra** | urfave/cli | As proposed |
| Logging | `log/slog` JSON | zap, zerolog | Standard library, structured, good enough performance |
| Metrics | `prometheus/client_golang` | OpenTelemetry metrics | As proposed; OTel tracing can be added later without conflict |
| Password hashing | Argon2id (`x/crypto`) | bcrypt, scrypt | Current recommendation; parameters tuned to the container's memory limit |
| Encryption | AES-256-GCM, standard library | age, libsodium bindings | No extra dependency; envelope scheme in ADR-0005 |
| Domain handling | `x/net/idna`, `x/net/publicsuffix`, `net/netip` | third-party parsers | Maintained by the Go team; `netip` gives canonical IPv4/IPv6 and prefix handling |
| Frontend | **React + TypeScript + Vite** | SvelteKit, Next.js | As proposed; no server rendering needed for an authenticated tool |
| UI components | **shadcn/ui** (Radix primitives) | MUI, Mantine, Ant | Accessible primitives, source lives in the repo, no visual lock-in to a "template" look |
| Styling | **Tailwind CSS** with CSS-variable design tokens | CSS modules, vanilla-extract | As proposed |
| Data fetching / state | TanStack Query; URL as state for filters | Redux, Zustand | Server state is nearly all the state; filters in the URL make views shareable |
| Routing | TanStack Router (typed search params) | React Router | Typed search params fit a filter-heavy asset explorer. React Router is acceptable |
| Tables | TanStack Table + virtualisation | AG Grid | Headless, so semantics and styling stay ours |
| Forms | React Hook Form + Zod | Formik | Schema validation shared with wizard steps |
| Charts | Recharts (SVG) with a data-table alternative for every chart | visx, ECharts, uPlot | Enough for the dashboard's few charts; SVG is inspectable. Re-evaluated if accessibility testing finds it lacking |
| API client | generated with `openapi-typescript` | hand-written | One source of truth |
| Live updates | **Server-Sent Events** | WebSockets, polling | One-directional, plain HTTP, works through nginx, automatic reconnect, cookie auth |
| Primary database | **PostgreSQL** (current major, pinned) | — | As proposed |
| Analytical database | **none now**; ClickHouse only on measured need | TimescaleDB | As instructed |
| Deployment | **Docker Compose** | Kubernetes | As proposed |
| Runtime images | distroless (api, worker), `nginx-unprivileged` (frontend) | alpine, scratch | Non-root, no shell, small attack surface |
| CI | **GitHub Actions** | — | As proposed: lint, test, build, multi-arch images, dependency and image scanning |
| Backend tests | `testing` + `testcontainers-go` (real PostgreSQL) | mocks of the database | Queue and upsert behaviour must be tested against the real engine |
| Frontend tests | Vitest + Testing Library; Playwright + `@axe-core/playwright` | Cypress, Jest | E2E and automated accessibility checks in the same runner |
| Lint / security | `golangci-lint`, `govulncheck`, `gosec`; ESLint (+ `jsx-a11y`), `npm audit`; image scan with Trivy | — | |

## Deviations in Phase 1 (recorded, not hidden)

- Integration tests use a throwaway PostgreSQL container started by `scripts/dev.sh gotest` rather than
  `testcontainers-go`, because toolchains themselves run in containers on the development host.
- `oapi-codegen` is not adopted yet (see ADR-0010 status, open question Q15).
- Versions pinned in Phase 1: Go 1.27.4, PostgreSQL 18.7, nginx-unprivileged 1.30.6, Node 24, React 19.3,
  Vite 8.4, Tailwind CSS 4.3, TypeScript 7.0, TanStack Router 1.171 / Query 5.108, Playwright 1.65.2,
  pgx 5.13, goose 3.30, sqlc 1.31.1.
- shadcn/ui's generator was not used; the handful of primitives needed so far are written directly on
  native elements (`<dialog>`, `<progress>`, `<select>`), which gives focus handling and semantics for free.
  Radix-based components will be added when a component needs behaviour native HTML lacks (combobox, menu).

## Things deliberately not added

Redis, Kafka/NATS, ClickHouse, Kubernetes, an ORM, a GraphQL layer, a separate scheduler service, a
plugin runtime. Each can be justified later by a measurement; none is needed for the stated scope.

## Host prerequisites found during inspection (2026-12-07)

The development host has Docker Engine 29.1.3 but **neither the Compose plugin nor Buildx** is installed
(`docker compose` and `docker buildx` are unknown commands). Both are needed from Phase 1. Installing them
is a host-level change and is listed as a question for approval.
