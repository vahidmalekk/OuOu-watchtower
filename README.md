# Watchtower

Open-source **External Attack Surface Management**. Watchtower keeps an inventory of what an
organisation exposes to the Internet, re-checks it on a schedule, and tells you what changed: a new
subdomain, a DNS record that moved, a port that opened, a web server that started answering, a known
vulnerability that appeared or was fixed.

It runs well-known reconnaissance tools (Subfinder, Amass, dnsx, naabu, httpx, Nuclei) in an isolated
worker and a headless browser in a container of its own, normalises their output into one asset inventory in PostgreSQL, and shows it in a web interface.

> **Status: early development.** The discovery, monitoring and vulnerability-assessment workflow works
> end to end and is covered by tests, but there is no tagged release and it has not been hardened for
> production. What is and is not verified is written down in [`docs/PROGRESS.md`](docs/PROGRESS.md).

> **Only use Watchtower against assets you own or have written permission to assess.**

![Project vulnerability assessment report](docs/screenshots/70-project-vulnerability-report.png)

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Set it up](#set-it-up)
- [First steps in the interface](#first-steps-in-the-interface)
- [Operating it](#operating-it)
- [Development and tests](#development-and-tests)
- [Documentation](#documentation)
- [Limits](#limits)

## What it does

| Area | What you get |
|---|---|
| **Projects and scope** | Authorised domains, hostnames, IP addresses and CIDR ranges, exclusions (also by pattern), a scan interval, and a per-project choice of which tools may run. |
| **Subdomain discovery** | Subfinder, crt.sh (certificate transparency), the Wayback Machine, OWASP Amass and DNS brute force with a built-in or your own word list; then variations of the names found (alterx) and, optionally, names an AI model proposes, each kept only if it exists in DNS. With wildcard-DNS detection so a zone that answers for every name does not flood the inventory. |
| **DNS monitoring** | A, AAAA, CNAME, MX, NS and TXT records, CDN/WAF recognition, and a careful "is it really gone?" check before anything is marked inactive. Each domain's queries go to that domain's own name servers first (found the way `dig NS example.com` finds them and checked before use); the resolvers you configure answer whatever those cannot. |
| **Host profiles** | Open TCP ports (naabu, the 1000 most common by default), HTTP status, title, web server and technologies (httpx). The assets list filters by status code, including regular expressions such as `30[12]` or `5xx`, and every hostname has a button that opens it in a new tab. |
| **Virtual hosts** | On every web server address that is not behind a CDN or WAF, the same request is repeated with each known hostname of the project and a word list as the `Host` header. Names that get a page of their own are reported: hidden sites that do not resolve in DNS, and origin servers that answer directly for a name whose DNS points at a CDN. |
| **Screenshots** | A picture of every web page that answers, taken by a headless browser in its own container. Shown in a gallery, in each host's details and in Telegram messages. |
| **Vulnerability assessment** | Nuclei with a template policy (severities, tags, excluded templates), a browsable template catalogue, findings with history, "accept risk" and "false positive" decisions, automatic resolution and reopening, and a per-project report that also says which hosts were *not* checked and why. |
| **Change events** | New and rediscovered assets, DNS and address changes, ports and services, new and resolved vulnerabilities. A failed or partial scan is never treated as evidence that something disappeared. |
| **Alerts** | A page of its own for the changes worth a look right away — a new open port on a known host, a new IP address, a new vulnerability, a changed HTTP status, a new subdomain — with counts per kind. The same alerts lead the message each channel gets after a scan. |
| **Notifications** | Mattermost, Telegram or a generic webhook: one message per scan, with a separate severity threshold for vulnerabilities. On Telegram every new subdomain also arrives as its own message with its IP addresses, CDN, technologies, screenshot and number of findings, and a **Details** button that shows the Nuclei report in place. |
| **Administration** | Roles (viewer, operator, administrator), API tokens, an audit log, encrypted provider API keys, tool settings validated field by field (there is no free-text "extra arguments" box). |

More screenshots are in [`docs/screenshots/`](docs/screenshots).

## How it works

### Components

Everything runs from one Docker Compose file. One Go binary provides the API server, the worker and the
database migrations; the web interface is a React application served by nginx.

```mermaid
flowchart LR
    user([Browser])

    subgraph host["Docker host"]
        direction LR
        fe["frontend<br/>nginx + React"]
        api["api<br/>Go HTTP API"]
        db[("postgres<br/>inventory, queue,<br/>events, audit log")]
        wk["worker<br/>scans + notifications"]
        tools["Subfinder · crt.sh · Amass<br/>dnsx · naabu · httpx · Nuclei"]
        wk --- tools
        shot["screenshot<br/>headless Chromium<br/>behind an address filter"]
        wk -- "shots network" --> shot
    end

    inet(("Internet:<br/>targets, data sources,<br/>chat services"))

    user -- "HTTP :8080" --> fe
    fe -- "edge network" --> api
    api -- "data network" --> db
    wk -- "data network" --> db
    wk -- "egress network" --> inet
    shot -- "egress network" --> inet
```

Things worth knowing about this layout:

- **Only the frontend publishes a port.** PostgreSQL, the API and the worker are reachable only on
  internal Docker networks.
- **Only the worker and the screenshot service have outbound access.** The worker is the only place
  where external tools run; the API never executes a tool. The screenshot service has no route to the
  database, and every connection its browser makes passes a filter that refuses internal addresses.
- **PostgreSQL is also the job queue.** The API and the scheduler insert scans; workers claim them with
  row locks and a lease, so a crashed worker's scan is picked up again.
- **Secrets are generated on first start** into a Docker volume: database passwords, the key that
  encrypts stored API keys and notification secrets, and a one-time setup code.

### What a scan does

Each tool belongs to a level of intrusiveness, and a project decides how far a scan may go. A
passive-only project never sends a packet towards its targets.

| Level | Meaning | Tools |
|---|---|---|
| 0 | Passive: third-party data only | Subfinder, crt.sh, Wayback Machine |
| 1 | Ordinary DNS queries | dnsx, DNS brute force, Amass, alterx, AI subdomain guesses |
| 2 | Connects to the hosts | naabu (ports), httpx (HTTP), virtual host scan, screenshots |
| 3 | Vulnerability checks | Nuclei |

```mermaid
flowchart TD
    start([Scan starts:<br/>schedule or button]) --> scope[Load project scope,<br/>tools and settings]
    scope --> ns[Find each domain's<br/>own name servers]
    ns --> wild[Wildcard DNS check]
    wild --> enum

    subgraph enum["Subdomain enumeration (in parallel)"]
        direction LR
        sf[Subfinder]
        crt[crt.sh]
        wb[Wayback Machine]
        am[Amass]
        bf[DNS brute force]
    end

    enum --> ingest["Canonicalise each name,<br/>check it against the scope,<br/>store asset + source"]
    ingest --> vary["From the names found:<br/>alterx variations, and names an AI model<br/>proposes (only with a provider connected).<br/>Kept only if they exist in DNS"]
    vary --> resolve[dnsx: resolve names,<br/>collect DNS records, detect CDN]
    resolve --> gone[Confirm names that<br/>stopped resolving]
    gone --> l2{Probing<br/>permitted?}
    l2 -- no --> diff
    l2 -- yes --> ports[naabu: open ports<br/>hosts behind a CDN are skipped]
    ports --> http[httpx: status, title,<br/>server, technologies]
    http --> vh[Virtual host scan of addresses<br/>that are not behind a CDN]
    vh --> shots[Screenshots of the<br/>pages that answered]
    shots --> l3{Vulnerability<br/>checks permitted?}
    l3 -- no --> diff
    l3 -- yes --> upd[Update Nuclei templates]
    upd --> nuc[Nuclei on in-scope hosts<br/>that answer HTTP,<br/>within the template policy]
    nuc --> diff[Compare with the previous state:<br/>create change events]
    diff --> notify[Send one notification<br/>per channel]
    notify --> done([Scan completed,<br/>partially completed or failed])
```

Rules the pipeline follows:

- **Every name a tool reports is treated as untrusted.** It is canonicalised and must lie under the
  domain the tool was asked about; anything else is counted as *rejected* and shown, never silently
  dropped.
- **Third-party infrastructure is not scanned.** A CNAME target outside the scope is recorded but never
  probed, and private addresses are skipped unless you allow them explicitly.
- **The first scan of a project is a baseline** and does not raise "new asset" alerts.
- **A tool that fails makes the scan "partially completed"**; the other tools still run and nothing is
  marked as gone on the strength of an incomplete scan.

### Life of an asset and of a finding

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Unverified: reported by a tool
    Unverified --> Verified: resolves in DNS
    Verified --> Inactive: missed N completed checks
    Inactive --> Verified: resolves again
```

```mermaid
stateDiagram-v2
    direction LR
    [*] --> Open: found by Nuclei
    Open --> Resolved: not found by N completed checks
    Resolved --> Open: found again
    Open --> Decided: accepted risk or false positive
    Decided --> Open: decision withdrawn
```

Nothing is deleted when it disappears. Assets become inactive and findings become resolved, and both keep
their history.

## Set it up

### Requirements

- A Linux host with a recent Docker Engine and the Compose plugin.
- **2 CPUs and 4 GB of memory at least; 4 CPUs and 8 GB recommended.** Nuclei alone needs about 500 MB,
  Amass about 350 MB, and the screenshot browser up to 1 GB.
- About **15 GB of disk** for the images, build cache and data.
- Outbound Internet access from the host: the tools query public data sources and your targets.

### 1. Get the code and start it

```sh
git clone https://github.com/vahidmalekk/OuOu-watchtower.git
cd OuOu-watchtower
cp .env.example .env        # optional: every value has a working default
docker compose up -d --build
```

The first build compiles every tool from pinned source and takes 10 to 20 minutes. Later builds reuse
the cache.

### 2. Create the first administrator

```sh
docker compose logs api | grep one_time_setup_code
```

Open the web interface, enter that code, and create your account. There are no default credentials, and
the code stops working once the first account exists.

### 3. Decide how you reach the interface

By default the interface listens on `127.0.0.1` only: HTTPS on port `8443`, and plain HTTP on `8080`,
which redirects to HTTPS. Choose one of these:

| Option | How | When |
|---|---|---|
| **SSH tunnel** (default) | `ssh -L 8443:127.0.0.1:8443 user@host`, then open `https://127.0.0.1:8443` | One or a few operators. Nothing is exposed. |
| **Direct on a public address, built-in HTTPS** | `WATCHTOWER_BIND_ADDRESS=0.0.0.0`, `WATCHTOWER_TLS_PORT=443` and `WATCHTOWER_TLS_NAMES=<the address or name you type into the browser>` in `.env`, then open `https://<address>` | The interface must be reachable from other machines and you have no proxy. |
| **TLS reverse proxy of your own** | Put Caddy, nginx or Traefik with a certificate in front of `127.0.0.1:8080`, and set `WATCHTOWER_TLS=off` and `WATCHTOWER_PUBLIC_URL=https://watchtower.example.com` in `.env` | You already run a proxy that holds your certificates. |

After changing `.env`, apply it with `docker compose up -d`.

**The certificate.** Without one of your own, the interface creates a self-signed certificate at its
first start and keeps it. The connection is encrypted, but browsers cannot verify who the server is and
show a warning the first time; compare the fingerprint in `docker compose logs frontend` with the one the
browser shows, then accept it. To use a real certificate, put `fullchain.pem` and `privkey.pem` into
[`deploy/tls/`](deploy/tls/README.md) and recreate the frontend. Watchtower does not request
certificates (Let's Encrypt) by itself.

```mermaid
flowchart LR
    op([Operator]) -- HTTPS --> proxy["Reverse proxy<br/>with a TLS certificate"]
    proxy -- "HTTP 127.0.0.1:8080" --> fe[frontend]
    fe --> api[api] --> db[(postgres)]
    wk[worker] --> db
    wk --> inet((Internet))
```

### 4. Settings worth looking at

All settings live in [`.env.example`](.env.example) with comments. The ones people change most:

| Setting | Default | Meaning |
|---|---|---|
| `WATCHTOWER_BIND_ADDRESS`, `WATCHTOWER_PORT` | `127.0.0.1`, `8080` | Where the interface listens. |
| `WATCHTOWER_TLS`, `WATCHTOWER_TLS_PORT`, `WATCHTOWER_TLS_NAMES` | `selfsigned`, `8443`, empty | Built-in HTTPS: on or `off`, the port it is published on, and the names for the self-signed certificate. |
| `WATCHTOWER_PUBLIC_URL` | empty | The public `https://` address when behind a proxy. Makes the session cookie `Secure`. |
| `WATCHTOWER_WORKER_MEMORY`, `WATCHTOWER_WORKER_CPUS` | `1536M`, `1.0` | Worker limits. Raise both if you run large Nuclei scans. |
| `WATCHTOWER_MAX_RUNNING_SCANS` | `2` | Scans running at the same time across all workers. |
| `WATCHTOWER_SCAN_TIMEOUT`, `WATCHTOWER_TOOL_TIMEOUT` | `30m`, `15m` | Time limits. Vulnerability checks get extra time automatically. |
| `WATCHTOWER_ALLOW_INTERNAL_PROBE` | `false` | Allow probing of hosts on private addresses. Leave off unless you scan an internal lab. |
| `WATCHTOWER_NOTIFY_ALLOW_CIDRS` | empty | Internal networks that notifications may be sent to (self-hosted Mattermost). |
| `WATCHTOWER_GOPROXY`, `WATCHTOWER_ALPINE_MIRROR` | public defaults | Build-time mirrors for hosts that cannot reach the Go module proxy or Alpine's package server. Modules and packages stay signature-verified. |

More workers: `docker compose up -d --scale worker=2`.

### Hosts with restricted Internet access

If the host cannot reach Docker Hub, load the base images another way (for example
`docker save … | ssh host docker load` from a machine that can), then build as usual. If it cannot reach
`proxy.golang.org` or Alpine's package server, set the two mirror settings above.

## First steps in the interface

1. **Tools**: check that every tool shows *Installed*. Open a tool's **Details** to change its settings.
2. **API Credentials** (optional): add keys for Subfinder's data sources. Many sources return far more
   with a key.
3. **Notifications** (optional): add a Mattermost, Telegram or webhook channel and send a test message.
   **AI Providers** (optional, administrators) stores the connection to Claude, OpenRouter, Venice AI
   or your own Ollama server. The **Assistant** page (operators) then answers questions about a
   project in a chat, from a summary of its scan results. With a hosted provider that summary leaves
   your server; see the user guide before you enable it. Findings and Nmap service scans also get
   a **Check with AI** button: an opinion (likely real, likely a false positive, check by hand) that
   never changes the finding. AI is optional: without a provider none of this is shown.
4. **Projects → New project**: enter the domains you are authorised to assess, tick the tools that may
   run, set the scan interval, and start the first scan.
5. Read the results under **Assets**, **Events**, **Vulnerabilities**, and the report on the project page.

The full walkthrough is in [`docs/user-guide.md`](docs/user-guide.md).

## Operating it

**Back up two Docker volumes together**: `pgdata` (the database) and `secrets` (the encryption key).
A database restored without its key cannot decrypt stored API keys and notification secrets.

```sh
docker compose exec -T postgres sh -c 'pg_dump -U "$POSTGRES_USER" "$POSTGRES_DB"' | gzip > watchtower.sql.gz
```

**Upgrade**: `git pull && docker compose up -d --build`. Database migrations run automatically before
the API and the worker start.

**Logs**: `docker compose logs -f api worker`. They are structured JSON and never contain secrets.

**Nuclei templates** are kept in the `tooldata` volume, updated before each vulnerability check and on a
timer, and can be updated by hand on the *Tools → Nuclei templates* page.

## Development and tests

No toolchain is needed on the host; everything runs in containers.

```sh
scripts/dev.sh gotest          # Go tests with the race detector against a real PostgreSQL
scripts/dev.sh npm run typecheck
scripts/e2e.sh                 # browser tests of the whole workflow in a closed DNS lab
```

- The Go tests replace the external tools with scripts that replay output captured from the real
  programs. The browser suite and the lab run the real tools.
- [`tests/lab/`](tests/lab) is an isolated laboratory of deliberately vulnerable applications for
  testing vulnerability detection end to end. It publishes no ports. Read its README before starting it.
- Adding a tool takes one adapter file and one pipeline step: [`docs/adapter-guide.md`](docs/adapter-guide.md).

Repository layout:

| Path | Contents |
|---|---|
| `cmd/watchtower` | The single binary: `server`, `worker`, `migrate`. |
| `internal/api` | HTTP API, authentication, roles, audit log. |
| `internal/discovery` | The scan pipeline. |
| `internal/tools` | One adapter per tool: settings, command line, output parser. |
| `internal/notify` | Notification channels and message building. |
| `internal/store`, `migrations` | SQL queries (sqlc) and schema migrations (goose). |
| `web` | React + TypeScript + Tailwind front end, Playwright tests. |
| `deploy/docker` | Dockerfiles. |
| `tests/lab` | The vulnerable-application laboratory. |

## Documentation

| Document | Contents |
|---|---|
| [`docs/user-guide.md`](docs/user-guide.md) | Using the product, troubleshooting. |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, data flow, design choices. |
| [`docs/database.md`](docs/database.md) | Schema and migrations. |
| [`docs/threat-model.md`](docs/threat-model.md) | Threats considered and how each is handled. |
| [`docs/adr/`](docs/adr) | Decision records. |
| [`docs/adapter-guide.md`](docs/adapter-guide.md) | Adding a tool. |
| [`docs/testing-strategy.md`](docs/testing-strategy.md) | What is tested and how. |
| [`docs/PROGRESS.md`](docs/PROGRESS.md) | Current state: verified, not verified, known limits. |
| [`ROADMAP.md`](ROADMAP.md) | What comes next. |

## Limits

- The built-in HTTPS uses a self-signed certificate unless you supply your own; certificates are not
  requested or renewed automatically.
- Single organisation: there are roles, but no tenants.
- Nuclei runs HTTP templates only, without out-of-band (interactsh) checks, so blind vulnerabilities are
  not detected.
- Amass and crt.sh run without API keys.
- One worker is the tested setup.

## Licence

Apache-2.0, see [`LICENSE`](LICENSE). The worker image contains third-party tools under their own
licences, listed in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
