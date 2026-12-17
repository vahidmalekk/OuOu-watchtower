# Watchtower

Open-source **External Attack Surface Management**. Watchtower keeps an inventory of what an
organisation exposes to the Internet, re-checks it on a schedule, and tells you what changed: a new
subdomain, a DNS record that moved, a port that opened, a web server that started answering, a known
vulnerability that appeared or was fixed.

It runs well-known reconnaissance tools (Subfinder, Amass, dnsx, alterx, naabu, httpx, Nmap, Nuclei) in an isolated
worker and a headless browser in a container of its own, normalises their output into one asset inventory in PostgreSQL, and shows it in a web interface.

> **Status: early development.** The discovery, monitoring and vulnerability-assessment workflow works
> end to end and is covered by tests, but there is no tagged release and it is not production-ready.
> **Blocker for a production release: backup and restore have never been demonstrated** (the script
> and the procedure exist; no restore has been carried out). What is and is not verified is written
> down in [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) and
> [`docs/REMAINING_FINDINGS.md`](docs/REMAINING_FINDINGS.md).

> **Only use Watchtower against assets you own or have written permission to assess.**

![Project vulnerability assessment report](docs/screenshots/70-project-vulnerability-report.png)

Optional AI features, shown only when you connect a provider: a chat about a project's results, and
an opinion on each finding. The two pictures show example data.

| Assistant | AI check of a finding |
|---|---|
| ![Assistant answering a question about a project](docs/screenshots/80-assistant.png) | ![AI opinion on a finding](docs/screenshots/81-ai-check-finding.png) |

## Contents

- [What it does](#what-it-does)
- [How it works](#how-it-works)
- [Set it up](#set-it-up)
- [First steps in the interface](#first-steps-in-the-interface)
- [Operating it](#operating-it)
- [Check your installation](#check-your-installation)
- [Development and tests](#development-and-tests)
- [Documentation](#documentation)
- [Limits](#limits)
- [Where and how AI is used](#where-and-how-ai-is-used)

## What it does

| Area | What you get |
|---|---|
| **Projects and scope** | Authorised domains, hostnames, IP addresses and CIDR ranges, exclusions (also by pattern), a scan interval, and a per-project choice of which tools may run. |
| **Subdomain discovery** | Subfinder, crt.sh (certificate transparency), the Wayback Machine, OWASP Amass and DNS brute force with a built-in or your own word list; then variations of the names found (alterx) and, optionally, names an AI model proposes, each kept only if it exists in DNS. With wildcard-DNS detection so a zone that answers for every name does not flood the inventory. |
| **DNS monitoring** | A, AAAA, CNAME, MX, NS and TXT records, CDN/WAF recognition, and a careful "is it really gone?" check before anything is marked inactive. Each domain's queries go to that domain's own name servers first (found the way `dig NS example.com` finds them and checked before use); the resolvers you configure answer whatever those cannot. |
| **Host profiles** | Open TCP ports (naabu, the 1000 most common by default), HTTP status, title, web server and technologies (httpx). The assets list filters by status code, including regular expressions such as `30[12]` or `5xx`, and every hostname has a button that opens it in a new tab. |
| **Virtual hosts** | On every web server address that is not behind a CDN or WAF, the same request is repeated with each known hostname of the project and a word list as the `Host` header. Names that get a page of their own are reported: hidden sites that do not resolve in DNS, and origin servers that answer directly for a name whose DNS points at a CDN. |
| **Screenshots** | A picture of every web page that answers, taken by a headless browser in its own container. Shown in a gallery, in each host's details and in Telegram messages. |
| **Service identification** | Nmap on the open ports that are not web servers: what runs there and in which version, plus checks for common misconfigurations (a database, cache or FTP server that answers without a password, an open mail relay). Each is reported as a finding. Nmap is installed at build time under its own licence and can be left out. |
| **Vulnerability assessment** | Nuclei with a template policy (severities, tags, excluded templates), a browsable template catalogue, findings with history, "accept risk" and "false positive" decisions, automatic resolution and reopening, and a per-project report that also says which hosts were *not* checked and why. |
| **Change events** | New and rediscovered assets, DNS and address changes, ports and services, new and resolved vulnerabilities. A failed or partial scan is never treated as evidence that something disappeared. |
| **Alerts** | A page of its own for the changes worth a look right away — a new open port on a known host, a new IP address, a new vulnerability, a changed HTTP status, a new subdomain — with counts per kind. The same alerts lead the message each channel gets after a scan. |
| **Notifications** | Mattermost, Telegram or a generic webhook: one message per scan, with a separate severity threshold for vulnerabilities. On Telegram every new subdomain also arrives as its own message with its IP addresses, CDN, technologies, screenshot and number of findings, and a **Details** button that shows the Nuclei report in place. |
| **AI (optional)** | Connect Claude, OpenRouter, Venice AI, DeepSeek or your own Ollama server and you get three things. An **Assistant**: a chat that answers questions about one project from a summary of its scan results. **Check with AI**: an opinion on a finding (likely real, likely a false positive, check by hand) with how to confirm and fix it, and a plain reading of a host's Nmap output. **AI subdomain guesses** during scans. An opinion never changes a finding. Without a provider none of this appears, and nothing is reported as missing or failed. |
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
| 1 | Ordinary DNS queries | dnsx, DNS brute force, Amass, alterx, AI subdomain guesses, TLD brute force (off unless ticked: it adds the domains it finds to the project) |
| 2 | Connects to the hosts | naabu (ports), httpx (HTTP), virtual host scan, screenshots |
| 3 | Vulnerability checks | Nmap service scan (identifies and tests services on open ports), Nuclei |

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
| `WATCHTOWER_SCAN_TIMEOUT`, `WATCHTOWER_TOOL_TIMEOUT` | `2h30m`, `15m` | Time limits. Vulnerability checks get extra time automatically. |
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
4. **Projects → New project**: enter the domains you are authorised to assess, tick the tools that may
   run, set the scan interval, and start the first scan.
5. Read the results under **Assets**, **Events**, **Vulnerabilities**, and the report on the project page.
6. **AI Providers** (optional, administrators): connect Claude, OpenRouter, Venice AI, DeepSeek or your own
   Ollama server, test the connection, choose a model and enable it. After that:
   - the **Assistant** page answers questions about a project in a chat;
   - findings and Nmap service scans get a **Check with AI** button;
   - scans ask the model for likely further subdomains (switch the tool "AI subdomain guesses" off
     if host names must not be sent during scans).

   With a hosted provider, the data needed for an answer leaves your server; with Ollama it stays
   on your own. Read the AI sections of the user guide before you enable a provider.

The full walkthrough is in [`docs/user-guide.md`](docs/user-guide.md).

## Operating it

[`docs/operations.md`](docs/operations.md) is the full guide: backup, restore, upgrade, rollback,
monitoring, log fields, troubleshooting and upkeep. In short:

**Back up the database and the `secrets` volume together.** A database restored without its
encryption key cannot decrypt stored API keys and notification secrets.

```sh
scripts/backup.sh /path/outside/this/host
```

The result holds the key and the data it protects: keep it off the host and encrypted. **No restore
has been carried out yet, by the project or in its tests**: run the restore drill in the operations
guide on a separate machine before you rely on a backup, and expect to correct steps of it (known
problems are listed in [`docs/REMAINING_FINDINGS.md`](docs/REMAINING_FINDINGS.md)).

**Upgrade**: take a backup, then `git pull && docker compose up -d --build`. Database migrations run
automatically before the API and the worker start, and only go forward: going back means restoring
the backup. Scans that are running are interrupted and start again from the state before they began.

**Logs**: `docker compose logs -f api worker`. They are structured JSON. Secrets are removed before a
line is written; the one exception is the one-time setup code, which is printed on purpose until the
first administrator exists.

**Nuclei templates** are kept in the `tooldata` volume, updated before each vulnerability check and on a
timer, and can be updated by hand on the *Tools → Nuclei templates* page.

## Check your installation

[`docs/benchmark.md`](docs/benchmark.md) is a test plan a person can follow with one domain and one
small VPS. You build a target whose right answers you know in advance (named subdomains, a fixed set
of open ports, two web pages, a hidden virtual host, two files that should not be public, and three
services without a password), scan it, and compare. It covers discovery, port scan, service
identification, vulnerability checks, change detection, notifications, the AI features and recovery,
and has a table for scan times.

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
| [`docs/benchmark.md`](docs/benchmark.md) | Test plan for checking an installation with one domain and one VPS. |
| [`ARCHITECTURE.md`](ARCHITECTURE.md) | Components, data flow, design choices. |
| [`docs/operations.md`](docs/operations.md) | Backup, restore, upgrade, rollback, monitoring, logs, troubleshooting. |
| [`docs/PRODUCTION_READINESS.md`](docs/PRODUCTION_READINESS.md) | What is ready, what is not, with evidence. |
| [`docs/FULL_ENGINEERING_REVIEW.md`](docs/FULL_ENGINEERING_REVIEW.md) | The engineering review of 2026-12-17: findings, fixes, what remains. |
| [`docs/PERFORMANCE_REPORT.md`](docs/PERFORMANCE_REPORT.md), [`docs/TEST_REPORT.md`](docs/TEST_REPORT.md) | Measurements and test results. |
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
- A scan that is interrupted (restart, upgrade, lost worker) starts again from the beginning. It
  reports what an uninterrupted scan would have reported, but the work is repeated, so upgrade
  between scans when you can. If the state saved before the scan is gone, the scan fails instead,
  and the project's next scan sets a new starting point and reports no changes.
- Backup and restore have not been demonstrated (see above).
- The worker, and the programs it starts, can read every secret, including the database owner's
  password: all services share one secrets volume.
- An administrator account can be kept locked by repeated wrong passwords, and there is no reset
  command.
- One CSV export holds at most 50,000 assets; a larger one is refused with the number, so narrow the
  filters.
- With "follow redirects" on, the HTTP probe follows a redirect to another public host outside the
  project (never to an excluded or internal address).
- A port that is no longer found, or a site that no longer answers, is reported after the project's
  "inactive after" number of scans in a row (default 3), not on the first scan. Until then the port
  stays in the host's list. Set the project to 1 to be told on the first miss.
- Schedules are intervals per project; there are no cron expressions.
- Roles apply to the whole installation: every signed-in user sees every project.
- History is never deleted (observations, events, tool runs, deliveries); there is no retention job.
- IPv6 targets are accepted but not scanned; hosts behind a CDN or WAF are never port-scanned.
- Only linux/amd64 images have been built.
- The browser test suite has not been re-run since 2026-12-07 and no longer matches the interface.
- The raw request and response of a Nuclei check are not stored, so an AI opinion on a finding is
  formed from the finding's details and the host's profile, not from the page the scanner saw.
- alterx tries a random selection of the variations it can build, so two scans do not try the same
  names; AI subdomain guesses and AI opinions have not been measured against real models here.
- A host that changes from one CDN provider to another is not announced.

## Where and how AI is used

AI is optional. Watchtower finds, scans and reports without it, and with no provider connected the
interface shows no AI button, label or warning. Everything below applies only after an
administrator enables a provider on the **AI Providers** page.

### The four places

| Where | Who starts it | What the model is sent | What comes back | What it can change |
|---|---|---|---|---|
| **Assistant** (its own page) | An operator or administrator asks a question | A text summary of one project (targets, in-scope hosts with addresses, CDN, web answer, open ports, identified services, technologies; open findings; recent changes; latest scans) and the last 12 messages of the conversation | An answer in the chat | Nothing. It has no tools and cannot start a scan or change a setting. |
| **Check with AI** on a finding | An operator or administrator presses the button | That finding (template, matcher, where it matched, extracted values, how many hosts share it) and that host's profile. For an Nmap finding, the script's output. | A verdict (likely real, likely a false positive, check by hand), why, what it means, how to confirm, how to fix | Nothing. The verdict is a note beside the finding; the decision stays with a person. |
| **Check with AI** on a host's service scan | An operator or administrator presses the button | What Nmap reported for that host's ports | A plain reading per port, concerns, what to do | Nothing |
| **AI subdomain guesses** (a scan step) | Every scan of a project that has the tool on | Up to 200 known host names of one domain | Up to 300 proposed names | A proposed name becomes an asset only if DNS confirms it exists under that domain |

The first three run only when someone asks. The fourth runs by itself during scans; switch the tool
off on the Tools page or in a project if host names must not be sent then.

### Providers

| Provider | Where requests go | What you enter |
|---|---|---|
| Claude (Anthropic) | `https://api.anthropic.com` | API key, model |
| OpenRouter | `https://openrouter.ai/api/v1` | API key, model |
| Venice AI | `https://api.venice.ai/api/v1` | API key, model |
| DeepSeek | `https://api.deepseek.com` | API key, model |
| Ollama | your own server, at the address you enter | address, model |

With a hosted provider the data in the table above leaves your server. With Ollama it goes to your
own Ollama server only. When several providers are enabled, the one marked as default answers.

### How it works

- **Requests are made by the worker.** The API container has no internet access. It stores the
  question, and a worker asks the provider and stores the answer; the page shows it when it is
  complete (not word by word).
- **Keys are encrypted** in the database, never returned by the API and never written to a log.
  The interface shows the last four characters only.
- **The connection test costs nothing.** It lists the provider's models and sends no prompt.
- **Requests pass the outbound network policy.** Hosted providers are reached over HTTPS at their
  fixed addresses only. An Ollama address may be on a private network, never on loopback or a
  link-local address. Redirects are not followed.
- **Limits per user:** 40 Assistant questions and 60 checks per hour.
- **Conversations are private** to the user who started them, administrators included. Opinions on
  findings are visible to everyone who can see the finding.
- **Questions and answers are not logged.** The audit log records who asked, about which project
  and through which provider.

### Safeguards against text planted on scanned hosts

Page titles, server banners and script output are written by whoever runs the scanned host, and
could contain text meant to steer a model. Three things limit what such text can do:

- It is passed as data inside a marked block, one value per line, with the block's markers made
  impossible to imitate, and the instructions tell the model to treat it as data only.
- The model cannot act. No AI feature can start a scan, change a setting, or close or hide a
  finding. Names it proposes are checked against the project's scope before any DNS query, so it
  cannot widen a scan.
- Answers are displayed as text with bold, code and lists only. Nothing in an answer becomes a
  link, an image or markup, so it cannot make your browser load anything.

Such text can still mislead what the model writes. Treat every answer as an opinion to check.

### If the provider is missing or fails

A scan never gets worse because of AI. Without a provider the AI scan step is not planned. If the
provider does not answer, rejects the key or returns nothing usable, that step is marked "skipped"
with the reason; the scan still completes and no failure alert is sent. A failed Assistant answer
or check shows the provider's reason in place and affects nothing else.

### What has and has not been verified

The request and answer formats of all five providers, the safeguards above and the behaviour
without a provider are covered by tests against stand-in servers. Against the real services, only
"an invalid key is refused" was checked, and only for Claude. No answer from a real model has been
evaluated here, so the quality of answers, verdicts and name guesses is unmeasured. Claude is called
over plain HTTP rather than through Anthropic's Go SDK, because compiling the SDK needs about
2.5 GB of memory.

## Licence

Apache-2.0, see [`LICENSE`](LICENSE). The worker image contains third-party tools under their own
licences, listed in [`THIRD_PARTY_LICENSES.md`](THIRD_PARTY_LICENSES.md).
