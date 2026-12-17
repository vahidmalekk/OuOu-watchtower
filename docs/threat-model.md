# Threat model (initial)

> **Status (2026-12-17).** This model was written before most of the product. A review found rows
> that describe controls which do not exist, and parts of the product it does not cover. Until it
> is rewritten, read it with these corrections:
> - There is no project membership: every signed-in user sees every project (T12 does not hold).
> - There is no key-rotation command (T9), no stored raw tool output (T8, T16), no notification
>   templates (T19), no HSTS header and no warning banner (T23; HTTPS is built in, self-signed by default).
> - Scope is decided by `scope.Scope.ClassifyHost` / `ClassifyAddr`, not by a function called
>   `Authorize` (T6). The TLD brute force can add targets by itself when a project switches it on.
>   The HTTP probe follows up to five redirects, and Nuclei is not restricted from following them.
> - Nuclei is a pinned release binary, and Nmap and Chromium are unpinned Alpine packages; CI does
>   no dependency or image scanning (T17).
> - The worker and the API can read the database owner's password in the shared `secrets` volume,
>   which weakens the two-role separation (T17, T18).
> - Not covered at all: project data sent to AI providers and text planted for a model, the
>   screenshot browser, Telegram subscribers and buttons, Nmap's active checks, the public landing page.
> - The remarks about security sensors on a shared development host no longer apply.

Living document; reviewed at the end of every phase and fully in Phase 8.

## Assets worth protecting

1. Provider API keys and notification secrets (direct monetary and access value).
2. The attack-surface inventory itself — a ready-made target list for an attacker.
3. The ability to launch network activity from the Watchtower host (abuse for unauthorized scanning).
4. Integrity of scope (what may be touched) and of the audit trail.
5. User credentials and sessions.

## Actors

Unauthenticated network attacker · authenticated low-privilege user (viewer, or member of another
project) · malicious or compromised target (controls DNS answers, certificate contents, anything a tool
reads) · compromised third-party data provider · compromised upstream tool or dependency · someone with
a copy of a database backup · an operator making an honest mistake.

## Trust boundaries

```
Browser/CLI --(1)--> nginx --> API --(2)--> PostgreSQL <--(2)--> Worker --(3)--> tool subprocess
                                                                    |--(4)--> internet: targets, data providers
                                                                    |--(5)--> notification destinations
Host / Docker --(6)--> containers, volumes, secrets
```

## Threats and controls (STRIDE-oriented)

| # | Threat | Boundary | Controls |
|---|---|---|---|
| T1 | Command injection through target values or tool options | 3 | No shell; argv arrays built by adapter code; targets via stdin/file; schema-validated options only; strict hostname/IP grammar at input; no free-form arguments |
| T2 | Argument injection (value starting with `-`) | 3 | Canonical validators reject such values; values never placed in flag position; `--` separators where a tool accepts positional input |
| T3 | Malicious tool output (HTML/script, terminal escapes, log forging, huge lines, deep JSON) | 3, 1 | Streaming parsers with line and total caps; values validated against asset grammars before storage; control characters stripped; UI renders text only; strict CSP; structured logs with escaped fields |
| T4 | Stored XSS via asset values, DNS TXT records, certificate fields | 1 | React text rendering, lint ban on raw HTML, CSP without inline script, exports as `text/csv` with formula-injection escaping (`=`, `+`, `-`, `@` prefixed) |
| T5 | SSRF through webhook / Mattermost URLs or credential validation | 5 | Outbound requests only from workers; dial-time IP check (after DNS resolution, so rebinding fails) blocking loopback, private, link-local, metadata and the Compose networks; HTTPS only by default; redirects not followed; explicit admin allow-list for internal destinations; response bodies size-capped and not shown verbatim to users |
| T6 | Unauthorized scope expansion (discovered asset becomes scan input; redirect/CNAME followed out of scope) | 3, 4 | Single `scope.Authorize` gate on every tool input; discovered assets default `out_of_scope` unless matched by a target; promotion is an explicit audited action; exclusions win; scope size limits; intrusiveness ceiling per project. Vulnerability checks (level 3) only ever receive web addresses of in-scope, verified hosts; Nuclei output about any other host is rejected; redirects are not followed and out-of-band interaction (interactsh) is off |
| T7 | Platform abuse to scan third parties | 1 | Authentication required; only operators/admins add targets; audit of every target change; public-suffix and reserved-range refusal; rate limits |
| T8 | Credential disclosure via API, logs, exports, process list, raw output | 1, 2, 3 | Write-only API fields; redacting log handler; per-execution redaction of exact secret values; secrets in files/env not argv; exports exclude secrets; no plaintext column |
| T9 | Credential disclosure from database theft or backup | 2, 6 | Envelope encryption; master key outside the database (secret file / separate volume); AAD binding; rotation command |
| T10 | Broken authentication (brute force, session theft, fixation) | 1 | Argon2id; throttling and backoff; opaque hashed sessions rotated at login; HttpOnly/SameSite cookies; idle and absolute expiry; revocation |
| T11 | CSRF | 1 | SameSite=Strict, custom header requirement, Origin check |
| T12 | Broken access control (IDOR across projects, privilege escalation) | 1 | Deny-by-default policy function; every query scoped by project membership; authorization tests enumerating each endpoint × role |
| T13 | SQL injection | 2 | Parameterised queries generated by sqlc; sort/filter fields mapped from allow-lists |
| T14 | First-run takeover (attacker reaches `/setup` before the owner) | 1 | One-time setup token from container log/secret file; default bind to `127.0.0.1`; setup endpoint permanently disabled afterwards |
| T15 | Denial of service: giant CIDR, enormous output, wildcard DNS explosion, queue flooding, slow clients | 1, 3 | Scope size caps; output caps; wildcard detection; per-project queue caps; request body limits; API rate limits; timeouts at every hop; container resource limits |
| T16 | Path traversal (target file import, raw-output access, tool temp files) | 1, 3 | Uploads parsed in memory with size limit, never written by user-supplied name; raw outputs addressed by ID in the database; temp dirs created by the engine |
| T17 | Compromised tool binary or dependency | 3, 6 | Pinned versions built from source with checksum verification; minimal environment; non-root, read-only filesystem, all capabilities dropped, no Docker socket; worker has database rights only as the application role; SBOM and vulnerability scanning in CI |
| T18 | Tampering with audit logs / repudiation | 2 | Append-only by database grant; actor, address and correlation ID on every entry |
| T19 | Notification content leaking sensitive data to third parties | 5 | Templates use an allow-listed field set; no secrets or raw evidence; test-send uses synthetic data |
| T20 | Notification flooding / duplicate alerts | 5 | Event dedup key; unique delivery per provider+event; rate limits; batching; baseline suppression |
| T21 | False "asset disappeared" conclusions from failed runs | — | Coverage-aware inactivity policy (ARCHITECTURE §10) |
| T22 | Information disclosure via metrics / health endpoints | 1 | Metrics on an internal listener not proxied by nginx; health endpoints reveal no detail unauthenticated |
| T23 | Plain-HTTP exposure of the UI on a public host | 1 | Default bind to loopback; documented TLS reverse-proxy setup; `Secure` cookies and HSTS when a public HTTPS URL is configured; warning banner when accessed over non-loopback HTTP |

## Residual risks accepted for v1

- A worker has direct database access; a fully compromised worker can read the inventory and decrypt
  credentials it is allowed to use (it holds the master key). Mitigation is containment, not prevention.
- DNS resolution necessarily reveals interest in a hostname to resolvers and the target's nameservers.
- Third-party data providers see which domains are queried with which API key.
- Host compromise (root on the Docker host) defeats all application-level controls.
- The shared development host runs runtime security sensors with enforcement policies; they are outside
  this project's control and may interfere with tool subprocesses.
