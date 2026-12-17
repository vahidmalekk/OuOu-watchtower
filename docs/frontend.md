# Frontend architecture and design system (proposed)

> **Status (2026-12-17).** The front end is built, and differs from this proposal in places: the code
> is in `web/src/routes/*.tsx`, `web/src/components/` and a hand-written `web/src/lib/api.ts` (no
> `features/` folder, no generated client); pages poll, there is no event stream; there is no code
> splitting, no table virtualisation and no linter; the navigation is Overview, Projects, Assets,
> Vulnerabilities, Screenshots, Scans, Alerts, Events, Assistant, Tools, API Credentials, AI
> Providers, Notifications, Workers, Audit Logs, Settings, plus the public pages `/welcome`,
> `/login` and `/setup`; the landing page, the primary button and the sign-in page use gradients and
> motion. The colour tokens below are the ones in `web/src/styles/index.css`.

## Architecture

- Vite + React + TypeScript single-page application, served as static files by nginx, same origin as the
  API (`/api/v1`), so authentication is a plain cookie and the Content-Security-Policy can be strict
  (`default-src 'self'`; no inline script; no third-party origins; fonts self-hosted).
- Structure: `routes/` (one folder per navigation entry), `features/` (domain logic and hooks per area:
  projects, assets, scans, tools, credentials, notifications…), `components/ui/` (design-system
  primitives), `lib/` (generated API client, SSE client, formatting).
- Server state through TanStack Query; filters, sort and pagination cursors live in the URL.
- One `EventSource` connection; messages carry resource IDs and invalidate the matching queries.
- Route-level code splitting. Long tables are virtualised.
- All values originating from tools or targets render as text nodes. `dangerouslySetInnerHTML` is banned
  by lint rule. Hostnames show Unicode and punycode forms when they differ.

Navigation: Overview · Projects · Assets · Discovery · Scans · Events · Tools · API Credentials ·
Notifications · Workers · Audit Logs · Settings.

Every page implements the same state contract through shared components: loading (skeleton), empty
(explanation + primary action), error (what failed + retry), partial failure (inline banner naming the
part that failed), success (toast announced to assistive technology), forbidden (what permission is
missing), long-running (progress + cancel where the backend supports it).

## Visual direction

A calm, dense, instrument-like interface: near-black blue-grey surfaces, one warm accent (amber — a
beacon, fitting the name, and distinct from both generic SaaS blue and "hacker green"), monospace for
every technical value, hairline borders instead of shadows, no gradients, motion only for state changes.

### Tokens

Contrast ratios below were calculated with the WCAG relative-luminance formula against the three surface
levels (background / surface / raised). They must be re-verified in the built interface.

**Dark (default)** — surfaces `#0B0E14` / `#11151C` / `#171C26`

| Token | Value | Contrast on bg / surface / raised | Use |
|---|---|---|---|
| `--text` | `#E6EAF2` | 16.0 / 15.2 / 14.2 | Body text |
| `--text-muted` | `#9AA4B5` | 7.7 / 7.3 / 6.8 | Secondary text |
| `--text-subtle` | `#7C879A` | 5.3 / 5.0 / 4.7 | Captions, placeholders |
| `--border` | `#2A3140` | 1.5 (decorative only) | Dividers that carry no meaning |
| `--border-strong` | `#66728A` | 4.0 / 3.8 / 3.5 | Input and control boundaries (needs ≥ 3:1) |
| `--accent` | `#F2B544` | 10.6 / 10.0 / 9.3 | Primary action, active nav. Text on accent is `#0B0E14` (10.6) |
| `--link`, `--sev-low` | `#6CB6FF` | 9.0 / 8.5 / 7.9 | Links |
| `--focus` | `#8AC7FF` | 10.8 / 10.2 / 9.5 | 2 px focus ring + 2 px offset |
| `--sev-critical` | `#FF7B72` | 7.7 / 7.3 / 6.8 | |
| `--sev-high` | `#FFA657` | 10.0 / 9.5 / 8.8 | |
| `--sev-medium` | `#E3C04A` | 11.0 / 10.4 / 9.7 | |
| `--sev-info` | `#9AA4B5` | 7.7 / 7.3 / 6.8 | |
| `--success` | `#56D364` | 10.0 / 9.5 / 8.9 | |

**Light** — surfaces `#FFFFFF` / `#F5F6F8` / `#ECEEF2`

| Token | Value | Contrast on bg / surface / raised |
|---|---|---|
| `--text` | `#10141C` | 18.4 / 17.1 / 15.9 |
| `--text-muted` | `#4A5565` | 7.6 / 7.0 / 6.5 |
| `--text-subtle` | `#5F6B7C` | 5.4 / 5.0 / 4.7 |
| `--border-strong` | `#7A8597` | 3.7 / 3.5 / 3.2 |
| `--accent` | `#8A5300` | 6.3 / 5.9 / 5.5 (white text on accent: 6.3) |
| `--link`, `--focus`, `--sev-low` | `#0B5CAD` | 6.7 / 6.2 / 5.7 |
| `--sev-critical` | `#B42318` | 6.6 / 6.1 / 5.7 |
| `--sev-high` | `#A84400` | 6.0 / 5.6 / 5.2 |
| `--sev-medium` | `#7A5B00` | 6.3 / 5.8 / 5.4 |
| `--success` | `#15692B` | 6.8 / 6.3 / 5.9 |

Severity medium and the accent are both warm; they are never distinguished by colour alone (see below),
and the accent is not used for status.

**Typography:** Inter (UI) and JetBrains Mono (hostnames, IPs, record data, IDs, timestamps, code), both
self-hosted and OFL-licensed. Base 14 px in dense views, 16 px in forms and prose; line height 1.5;
tabular figures for numeric columns. Text scales with the user's browser setting (`rem` units).

**Spacing and shape:** 4 px grid; control height 32 px in dense tables with a ≥ 24×24 px hit area
(WCAG 2.5.8) and 40 px in forms; 6 px radius; 1 px borders.

**Motion:** 120–160 ms opacity/transform transitions for overlays and state changes only; all disabled
under `prefers-reduced-motion`.

**Icons:** Lucide, one stroke weight; decorative icons `aria-hidden`, icon-only buttons have accessible
names and tooltips.

### Status and severity — never colour alone

Each severity and state has a fixed triple: **colour + icon shape + text label**.

| Meaning | Icon | Label |
|---|---|---|
| Critical | octagon | Critical |
| High | triangle | High |
| Medium | diamond | Medium |
| Low | circle | Low |
| Informational | "i" circle | Info |
| Running | spinner (static ring under reduced motion) | Running |
| Completed | check | Completed |
| Partially completed | half-filled circle | Partial |
| Failed | cross | Failed |
| Cancelled | slashed circle | Cancelled |
| Timed out | clock | Timed out |
| Queued / pending | hollow circle | Queued |
| Skipped | dash | Skipped |

### Core components

App shell (skip link, landmark regions, collapsible sidebar), page header, data table (sortable headers
as buttons with `aria-sort`, row actions, selection, keyboard navigation, sticky header, column
visibility), filter bar (chips removable by keyboard), status badge, severity badge, stat tile, chart
frame (title, summary sentence, "view as table" toggle), stepper/wizard, form field (label, hint, error
linked with `aria-describedby`), secret input (masked, write-only, reveal only for what was just typed),
dialog and drawer (focus trapped and restored), toast region (`role="status"` / `role="alert"`), code/log
viewer (monospace, wraps, text only), timeline, empty state, copy button.

### Key screens

- **Overview:** stat tiles (projects total/active, assets total/new/verified, running/failed/upcoming
  scans), server resource tiles (CPU, memory, storage, disk I/O: percentage, bar, figures, worded warning), asset growth chart, source distribution, recent changes, worker utilisation, tool health,
  notification delivery status. Every number links to the filtered list it was counted from.
- **Project wizard:** General → Targets (typed entry, paste, file import with per-line validation
  results) → Scope (exclusions, permitted intrusiveness, limits) → Discovery (modules and tools) →
  Schedules (per module, with computed next run) → Notifications → Review. Each step validates on
  "Next", errors are summarised at the top and focus moves to the summary.
- **Asset explorer:** search, faceted filters (type, status, verification, scope, source, first/last
  seen, tags), detail drawer with sources, relationships, observation history and change history; CSV and
  JSON export of the current filter.
- **Scan view:** live job and tool grid, durations, counts, warnings, cancel, sanitized log.
- **Tools / API Credentials:** per-tool health, version, modules using it, impact text before disabling,
  schema-driven configuration forms; provider list with required fields and status.
