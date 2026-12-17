# Using Watchtower

Only add targets you own or have written permission to assess.

## 1. Start it

```sh
cd /opt/watchtower
docker compose up -d --build
docker compose ps                     # api, frontend, postgres, worker should be running
```

The interface listens on `127.0.0.1`: HTTPS on port 8443, and plain HTTP on 8080, which redirects to
HTTPS (change with `WATCHTOWER_BIND_ADDRESS`, `WATCHTOWER_TLS_PORT` and `WATCHTOWER_PORT` in `.env`).
From a laptop: `ssh -L 8443:127.0.0.1:8443 user@server`, then open `https://127.0.0.1:8443`. The first
time, the browser warns about the self-signed certificate; see the README for using your own.

On a brand-new instance, create the first administrator with the one-time code from
`docker compose logs api | grep one_time_setup_code`.

## 2. Check the tools (Tools page)

Each tool shows whether it is installed on the workers and which version was detected. Subfinder and dnsx
ship inside the worker image; nothing is installed by hand.

- **Enable / Disable** switches a tool off for every project. The dialog says what you lose.
- **alterx** and **AI subdomain guesses** run after the other subdomain sources, on the names those
  found. Neither invents assets: a proposed name is checked in DNS and kept only if it exists, and
  never when it merely matches a domain's wildcard answer. Names outside the domain are dropped
  before any query is sent. Both need dnsx (DNS resolution) to be on.
  - **alterx** builds variations of known names (`api` becomes `api-v2`, `dev-api`, `api.staging`).
    By default it takes up to 500 known names per domain and tries 5,000 variations, three DNS
    queries each, at the rate set for dnsx. Raise or lower "Variations to try per domain" to taste.
  - **AI subdomain guesses** asks the connected AI model for names that fit the naming habits it
    sees. It is **optional**: it runs only when an AI provider is enabled on the AI Providers page.
    Without one the step is simply not part of the scan, and nothing is reported as failed. If the
    provider does not answer, the step is marked "skipped" and the scan goes on as usual. What is
    sent: up to 200 known host names of that domain, nothing else. Untick it in a project (or
    disable it here) if host names must not go to the AI provider during scans. Hosts it finds are
    listed as "found by ai-subdomains" with the provider's name.
- **Subdomain Center** asks the public service of that name for the subdomains it knows of a
  domain. It sends the domain name and nothing else. It is **off unless you tick it in a project**:
  the adapter expects a JSON list of names, as the service is used elsewhere, and has not yet been
  tried against the real service. If its step fails, the scan
  continues with the other sources. The address is `worker.subdomaincenter_url`.
- **TLD brute force** looks for a project's root domains under other endings: for `example.com` it
  asks DNS whether `example.net`, `example.org`, `example.co.uk` and so on are registered (they have
  name servers, while a made-up name under the same ending has none). It is **off unless you tick it
  in a project**, because of what it does with a hit: **a found domain that is on exactly the same
  name servers as a root domain you entered is added to that project as a root domain
  automatically** and is scanned with every tool the project ticked, starting in the scan that
  finds it. The project form says so when you tick it.
  - "The same name servers" means the whole set, compared with domains a person put into the
    project; a domain this step added itself is never the reason for adding another. Name servers
    that registrars and parking services give to everyone (for example those of large registrars)
    never count as yours. So a domain you own that is hosted elsewhere is not added: add it by hand.
  - Found domains on other name servers are named in the step's result and not added: in a real run
    for one name, 20 other domains were registered and only 2 of them were on the owner's name
    servers; the rest were parked or belonged to other companies. "Add only domains on the project's
    own name servers" (Tools → TLD brute force) can be switched off; every registered domain with
    the name is then added and scanned, whoever owns it.
  - A domain with the same name under another ending can belong to someone else. Put a domain that
    is not yours into the project's **exclusions**: an excluded name is never asked about and never
    added. If it was added already, remove it from the targets as well.
  - By default about 2,080 endings are tried (every top-level domain and second-level endings such
    as `co.uk`), one DNS query each plus one control query per ending, at the rate set for dnsx.
    Measured with the default settings: about five minutes per name at the start of a scan.
    "Try every ending" off leaves about a hundred common ones; "Your own endings" adds more.
  - "Domains added per scan, at most" (default 25) stops a short or common name from pulling
    hundreds of other people's domains into a project; what is over the limit is named in the
    step's result and not scanned. A project holds at most 500 targets.
  - A new domain is announced like a new subdomain ("New domain … found by TLD brute force and
    added to the project as a root domain"); what the first scan of a project finds is part of its
    starting point and is not announced. Every automatic addition is in the audit log
    (`project.targets.auto_add`).
- **Settings** are limited to the listed fields and validated; there is no free-form argument box.
- dnsx **Resolvers**: leave empty to use dnsx's public resolver list, or enter your own (one IP per line).
- dnsx **Ask each domain's own name servers first** (on by default): at the start of a scan Watchtower
  looks up the name servers of every authorized domain — what `dig NS example.com +short` prints — and
  keeps the ones that really answer for the zone. The wildcard check, the brute force and the
  resolution of hostnames for that domain are then sent straight to them. Their answers are first-hand
  and they do not rate-limit the way public resolvers do. A name server only answers for its own zone,
  so whatever it cannot answer (an alias that leaves the domain, a part of the zone that is delegated
  elsewhere) is asked again at the resolvers. The scan's first step, "find the domains' own name
  servers", lists which servers are used. The check that a name is really gone still goes to the
  resolvers, as a second opinion.

## 3. Add API keys (API Credentials page, administrators)

The provider list is read from the installed Subfinder, so it matches what the tool can use. Click
**Add key**, paste the key (`id:secret` for providers that need two values) and store it. Keys are
encrypted, never displayed again, and used from the next scan. Subfinder works without keys, but many
sources return nothing without one.

### AI providers (AI Providers page, administrators)

Here you store how Watchtower can reach an AI service. The settings are used by the **Assistant**
(next section), which sends a summary of a project's scan results to the enabled provider with each
question. This page itself, including its connection test, sends no scan data.

| Provider | What you enter | Where requests go |
|---|---|---|
| Claude (Anthropic) | API key (starts with `sk-ant-`), model | `https://api.anthropic.com` |
| OpenRouter | API key (starts with `sk-or-`), model | `https://openrouter.ai/api/v1` |
| Venice AI | API key, model | `https://api.venice.ai/api/v1` |
| DeepSeek | API key (starts with `sk-`), model | `https://api.deepseek.com` |
| Ollama (your own server) | Address, model; a bearer token only if a proxy in front of it asks for one | the address you enter |

1. Click **Configure** on a provider, paste the key (for Ollama: the address) and **Save**. The key
   is encrypted, and it is never displayed again; the page shows its last four characters only.
2. Watchtower tests the connection straight away; **Test connection** repeats it. The test asks the
   provider for its list of models (and, for OpenRouter and Venice AI, the status of the key). It
   sends no prompt, so it costs nothing. The test is run by a worker, because only workers have
   internet access: if it stays on "Testing…", check on the Workers page that a worker is running.
3. Open **Configure** again, choose one of the models the test found (type to search), tick
   **Enable this provider** and save. With more than one provider enabled, tick **Use as the default
   provider** on the one Watchtower should use.

**Remove** deletes the key, the model and the test result of a provider and switches it off.

If a test says the provider **refused access (HTTP 403)** with a key you know is good, the provider
is most likely not accepting requests from your server's address or country. Watchtower cannot
change that; a provider that serves your location, or Ollama on your own server, will work.

Ollama notes:

- The address is the one the *worker container* reaches Ollama on, for example
  `http://192.168.1.20:11434`. It may be on your private network (10.x, 172.16–31.x, 192.168.x).
- `127.0.0.1` and `localhost` are refused: inside a container they mean Watchtower itself, not your
  server. Use the server's network address, and make Ollama listen on it (`OLLAMA_HOST=0.0.0.0`; by
  default Ollama listens on 127.0.0.1 only). This also applies when Ollama runs on the same server
  as Watchtower. Do not open Ollama's port to the internet: it has no login of its own.
- Hosted providers are always reached over HTTPS at the fixed addresses above; they cannot be
  pointed anywhere else.

**AI is optional.** Watchtower works fully without an AI provider. As long as none is connected,
the pages show no AI buttons and no warnings; the Assistant page only says that it is an optional
feature.

### AI check of a finding and of a service scan

With a provider connected, two places get a **Check with AI** button (operators and administrators
press it; everyone who can see the finding can read the result):

- **A finding** (Vulnerabilities page and the project's assessment report: open the finding). The
  model answers with a verdict, **likely real**, **likely a false positive** or **check by hand**,
  then why, what it means for this host, how to confirm it by hand and how to fix it. It works for
  Nuclei findings and for findings raised from Nmap's checks. The verdict also shows as a small
  "AI:" label in the list.
- **A host's service scan** (Assets, open a host that has "Services on open ports"). The model
  explains in plain words what Nmap found on each port and what deserves attention.

What to know:

- **It is an opinion, not a decision.** It never closes, hides or changes a finding and never sets
  "accepted risk" or "false positive". That stays your choice (the **Decide** button).
- **The model does not see the page the scanner saw.** Watchtower does not keep the raw request and
  response of a Nuclei check. The model judges from the finding's details (template, matcher, where
  it matched, extracted values, how many hosts have the same finding) and from what Watchtower knows
  about the host (CDN, HTTP status, title, server, technologies, ports). For an Nmap finding it gets
  the script's full output. When that is not enough it is told to answer "check by hand".
- **What is sent:** the details of that one finding and that one host, or the service-scan output of
  that one host. Nothing else of the project. With a hosted provider this leaves your server.
- An answer that does not follow the expected form is shown as it is, with the cautious verdict
  "check by hand".
- **Check again** replaces the earlier opinion (not within 30 seconds). 60 checks per user and hour.
  The audit log records who asked for which check; the opinion's text is not logged.
- If you remove the provider later, opinions that exist stay readable; no new ones are offered.

### Assistant (Assistant page, operators and administrators)

A chat about one project, or about all projects together. Choose a project, or **All projects**
at the top of the list, click **New conversation** and ask in plain language, for example "What
should I fix first?", "Which hosts have SSH open?" or "What changed recently?".
The first AI provider feature: it needs one enabled provider on the AI Providers page (with several
enabled, the one marked as default answers).

How it works, and what that means for you:

- **What the AI sees.** With every question Watchtower sends a text summary of that project only:
  its targets, in-scope hosts with addresses, CDN, web answer, open ports, identified services and
  technologies, the open findings, the latest changes and the latest scans, plus the conversation so
  far. No API keys, no other project, no screenshots. With a hosted provider (Claude, OpenRouter,
  Venice AI, DeepSeek) this leaves your server; with Ollama it goes to your own Ollama server only. The page
  says which provider answers.
- **A conversation about all projects** gets, in the same amount of text as one project would: a
  line per project (status, targets, number of hosts, open findings by severity, last scan), the
  most severe open findings and the latest changes over all projects, each with its project's
  name, and the hosts of every project. Small projects are listed whole; of large ones only the
  most informative hosts fit, and the assistant is told how many of each project are missing. Use
  it for "which project needs attention first" and for comparing projects; for detail about one
  project, a conversation about that project shows more. Such a conversation sends data of every
  project to the AI provider, and it is kept when a project is deleted.
- **It only reads.** The assistant cannot start scans, change settings or look anything up. It sees
  the results as they were when you asked.
- **Large projects are cut.** A hosted provider gets up to about 400 hosts and 150 findings, a local
  model about 150 hosts and 60 findings (most ports first, most severe first). The assistant is told
  when a list is cut and is instructed to say so.
- **Answers can be wrong.** A model can misread data or state general knowledge as if it were about
  your project. Check anything important on the Assets and Vulnerabilities pages.
- **Text from scanned sites is treated as data.** Page titles and banners are written by whoever
  runs the scanned host. They are passed on one line each inside a marked block, and answers are
  shown as text only (no links, no images), so such text cannot make your browser load anything.
  It could still mislead the model's answer; this is a limit of all AI models.
- **Private.** A conversation is visible only to the user who started it, not to administrators.
  Deleting a project deletes its conversations. Questions and answers are not written to the logs;
  the audit log records who asked, about which project and through which provider.
- **Limits.** 40 questions per user and hour, 4,000 characters per question, one answer at a time
  per conversation. Each question costs what your provider charges for roughly the size of the
  summary plus the answer.
- Answers are written by a worker (only workers have internet access) and appear when complete,
  usually within some seconds to a minute; they are not shown word by word.

With Ollama, Watchtower asks for a context window of 16,384 tokens so that the project summary fits.
The model must support that size and the server needs the memory for it; small models also follow
the rules above less reliably than large hosted ones.

## 4. Add a notification channel (Notifications page)

- **Mattermost**: create an *incoming webhook* in Mattermost and paste its URL.
- **Telegram**: create a bot with @BotFather, add it to your chat or group, and enter the bot token and
  the chat ID (numeric, may start with `-`, or `@channelname`).
  Instead of (or besides) one chat ID, tick **Also send to everyone who starts the bot**: every person who
  opens the bot in Telegram and presses Start, and every group the bot is added to, becomes a recipient.
  - **Recipients** (button on the channel's row) lists them with their **Telegram ID**, name, status and
    the time of their last message. By default a new person is *Waiting for approval* until you press
    **Approve**; untick "New people must be approved here…" only if anyone who finds the bot may read your
    findings. **Remove** takes someone off the list for good (pressing Start again does not bring them
    back; **Allow again** does).
  - A person can send `/stop` to the bot, or block it: they show as *Stopped the bot* and receive nothing
    until they press Start again (and are approved again).
  - **Delivery history → Message** shows, for every message, the Telegram IDs it was sent to and which
    of them Telegram refused.
  - Use a bot that only Watchtower uses, and one channel per bot: Telegram hands a bot's incoming
    messages to one reader only. It can take up to about 10 seconds until someone who pressed Start
    appears in the list.
  - **One message per new subdomain** (on by default for Telegram): every newly found subdomain arrives
    as its own message with its IP addresses, whether it is behind a CDN/WAF, HTTP status and title,
    technologies, open ports and the number of open vulnerabilities by severity. The **🔍 Details**
    button under it rewrites the same message to add the host's Nuclei findings (severity, name,
    template, where it matched), read fresh at that moment; **▲ Hide details** folds it again. Other
    changes still come as one summary per scan. At most 40 such messages per scan; further new hosts
    are listed in the summary. The button works a few seconds after the press and only in chats that
    receive the channel. It needs a bot whose messages only Watchtower reads.
- **Webhook**: any HTTPS endpoint; it receives `{"source":"watchtower","text":"…","sent_at":"…"}`.

Choose whether the channel applies to all projects or one, the minimum severity and the event types, then
press **Test**. **Report vulnerabilities from** is a separate setting: it decides from which severity
(info, low, medium, high, critical — or off) findings of the vulnerability check are sent to this channel,
whatever the other two filters say. The default is medium. A worker sends the test message and the page shows the result.

Destinations must be public HTTPS addresses. For a self-hosted Mattermost on an internal network, list
that network in `WATCHTOWER_NOTIFY_ALLOW_CIDRS` in `.env` (and set `WATCHTOWER_NOTIFY_ALLOW_HTTP=true`
only if it has no TLS), then `docker compose up -d`.

## 5. Create a project (Projects → New project)

1. **General** — name, description, tags, time zone.
2. **Targets and scope** — one target per line (type is detected), or import a text file. Add exclusions
   for anything that must never be touched. Continue checks every line and shows what was understood.
   Exclusions can be:
   - a name — `legacy.example.com` excludes it and everything beneath it;
   - a pattern with `*` — `review-*` excludes every name with a label starting with `review-` (for
     example `review-fix-search.stg.example.com`); `review-*.stg.example.com` limits it to that zone;
     `*-preview.example.com` works too. A pattern needs at least three letters or digits;
   - an address or range — `203.0.113.9`, `203.0.113.128/25`.

   Excluded names are never resolved, never scanned and never appear in events or notifications. If a
   source reports one it is stored with the scope "Excluded" (Assets → Scope → Excluded) so you can see
   what was held back. Adding an exclusion later also applies to names that are already in the
   inventory, from the next scan on.
3. **Discovery** — what the project may do, and which tools run for it:
   - *Passive only* — third-party data sources; nothing is sent to the target.
   - *Passive sources and DNS resolution* (recommended) — also resolves names and collects DNS records.
   - *The above, plus HTTP probing and port scanning* — also connects to every verified in-scope
     hostname: requests its web pages (status, title, technologies) with httpx and scans its common TCP
     ports with naabu. Hosts behind a CDN or WAF are not port-scanned. This is active scanning: choose
     it only for systems you are authorized to test.
4. **Schedule** — manual, a preset (1 h … 1 week) or a custom interval (5 minutes to 30 days), and after
   how many consecutive "does not exist" answers an asset is marked inactive.
5. **Notifications** — which channels will report this project; whether the first scan should notify.
6. **Review** — check and create.

A project with a schedule gets its first scan automatically within seconds. Otherwise press **Start scan**.

## 6. Watch a scan

The project page and the Overview show a progress bar for the running scan (share of tool runs finished),
when the last scan ran and when the next one starts. The scan's own page lists every tool run with its
state, duration, accepted and rejected result counts and, on failure, the tool's (redacted) error output.
**Cancel scan** stops the running tools within a few seconds.

Scan states: Queued → Running → Completed / Partially completed (a tool failed or a warning was raised) /
Failed / Cancelled / Timed out.

### Server resources (Overview)

Under the key numbers the Overview shows four tiles for the server that runs Watchtower, refreshed every
5 seconds from the server's own kernel counters:

- **CPU** — share of all processors in use, with the 1- and 5-minute load average.
- **Memory** — used = total minus what the kernel reports as available (droppable cache is not "used").
- **Storage** — the disk that holds Watchtower's containers and data; "Almost full" appears from 90 %.
- **Disk I/O** — how much of the time the disk was busy, with current read and write rates.

The figures cover the **whole server**, including other software on it, not only Watchtower. A worker
running on another machine is not included.

## 7. Explore results

- **Assets** — search and filter by project, type, status, verification, scope, source and first-seen
  time; click an asset for its sources, related assets, change history and observations; **Export CSV**
  exports the current filter.
- **Events** — every detected change. Events from a project's first scan are marked *baseline*.

Columns for hostnames:

| Column | Meaning |
|---|---|
| IP address | Where the name points. "Behind cloudflare (CDN/WAF)" means the address belongs to a CDN or WAF; "Direct — no CDN detected" means it is the server's real address |
| HTTP | "Up · HTTP 200" (with the page title), "No HTTP response", or "Not checked" if the project does not permit HTTP probing |
| Open ports | Ports found open, "None open", or "Not scanned: behind … (CDN/WAF)" |
| Technologies | Software recognised from the web response (Nginx, PHP, WordPress, …) |

Filters: **Technology or service** (for example `nginx`, or `postgresql` for hosts with port 5432 open),
**Hosting** (direct or behind a CDN), **HTTP** (up or down), **HTTP status code** — a code (`404`), a class
(`4xx`) or a regular expression over the three digits (`30[12]`, `200|404`, `5\d\d`; `x` is any digit) —
**Open port**, and you can type an exact IP
address into Search. A service name that comes from a port number is a guess — the asset's detail view
marks it with a question mark. DNS records have their own "DNS record" column (type and value).

To set which ports are scanned: Tools → naabu. The default is the 1000 most common ports; switch
"Scan the 1000 most common ports" off for the 100 most common (about ten times faster), or list exact
ports under "Scan exactly these ports".

**Open** (the button at the end of each hostname's row, and at the top of its detail view) opens the
host in a new browser tab: the address the HTTP probe found, or `https://` plus the name if it has not
answered a probe. The request comes from your own browser, not from Watchtower.

### IP address and range targets

A project's targets can be IP addresses and address ranges (CIDR), alone or next to domains. They are
scanned directly, without any DNS step, so the project must permit probing (the port scan or the HTTP
probe ticked):

- A **single address** is a host from the start: its ports are scanned, its web pages are requested, a
  screenshot is taken and, if the project permits it, Nuclei checks it.
- In a **range**, every address is port-scanned (not the range's network and broadcast address, and not
  what you excluded). An address becomes a host when a port is open on it, and is then probed like a
  single address; a new one in a later scan is reported as a new host.
- A project with only addresses runs no subdomain or DNS tool. Addresses are scanned over IPv4; the
  limit of hosts per scan (Workers → Usage limits) also bounds how many addresses of a range are scanned.

**Reverse DNS (PTR).** For address targets the scan also asks DNS which hostname each scanned address
points back to. The names are shown with the address (in the table and in its detail view) and listed
as assets of their own. In a project of addresses alone they are *out of scope*: they are not scanned,
and "Scan this" on such a name adds it to the project if it is yours.

**The project form** shows only the tools that fit the targets: with addresses alone, the subdomain
and DNS tools are hidden and the port scan and HTTP probe start ticked.

Find them under Assets with **Type → IP address**. An address that one of your hostnames merely
resolves to is listed there too, as out of scope: it is not probed on its own unless you add it as a
target.

### Service scan (Nmap, optional)

Open ports that are not web servers are, by default, only labelled with the service that usually uses the
port number ("22 ssh?"). The **Nmap service scan** finds out what really runs there and checks it:

- For every open port on which no web server answered, it reports the program and version (for example
  "OpenSSH 8.9p1") and runs Nmap's default check scripts plus a set of misconfiguration checks.
- What a check shows to be wrong becomes a finding on the Vulnerabilities page, in the alerts and in
  notifications, like a Nuclei finding: an **open mail relay**, **anonymous FTP login**, **Redis**,
  **MongoDB** or **Memcached answering without a password**, a **MySQL** or **SQL Server account without
  a password**, **rsync** listing its modules, **Telnet** without encryption, **VNC** without a password.
- The host's detail view shows, per port, what was identified and the full output of each check, so a
  result that is not raised as a finding can still be read.

It only looks at ports the port scan found open, never at hosts behind a CDN, never guesses passwords
and never exploits anything; but it does use the service the way an attacker would test it (it asks a
mail server to relay a test message, logs in to FTP as "anonymous"). It therefore counts as a
vulnerability check: tick it per project next to Nuclei. It needs the port scan.

**Nmap is installed when you build the worker image**, from Alpine's packages; it is not part of this
repository. It has its own licence (the Nmap Public Source License), which is not a standard open-source
licence: if you pass a built image on to others, you are redistributing Nmap and must follow it. To build
without Nmap, set `WATCHTOWER_WITH_NMAP=false` in `.env` and rebuild the worker
(`docker compose build worker && docker compose up -d worker`); the tool is then listed as "not
installed" and the step is skipped. It does not tell you which CVEs a version has; it identifies the
version.

### Virtual hosts

> **Word list:** the scan has no list of its own. It uses the dnsx brute force list: the built-in list
> plus "Your own word list", both set under *dnsx brute force* on the Tools page.
> **CDN:** only direct addresses are scanned, never an address behind a CDN or WAF. A name whose DNS
> points at a CDN is still tried on your direct addresses; that is how an origin server is found.

A web server can serve many sites on one address and picks the site by the name in the request. The
**Virtual host scan** (Tools page; runs in projects that permit probing) looks for sites that are served
under a name DNS does not point at that server:

- It takes every address that a verified, in-scope hostname resolves to, that answered the HTTP probe
  and that is **not behind a CDN or WAF** (there the address belongs to the provider). Hosts that are an
  alias of a third party's name are left out for the same reason.
- On each address it asks for the same page under every hostname known for the project — including
  names that no longer resolve — and under the words of the dnsx brute force list (the built-in list
  plus your own words) for the domains that address serves. Only names inside the project's scope are
  sent, and every connection goes to that one address; no redirect is followed.
- An answer counts only if it differs from the answer for made-up names of the same domain, is the same
  when asked again, and made-up names still get the reference answer afterwards. If a large share of
  guessed names look like sites, the guesses on that address are discarded as unreliable.

Results appear in the hostname's detail view under **Virtual hosts**, as an event (*Virtual host found*,
also in a project's first scan) and under the asset filter "Found by → Virtual host scan":

| Result | Meaning |
|---|---|
| Hidden site | The name does not resolve in DNS, but the address serves a site of its own for it |
| Served directly | DNS points the name elsewhere (usually a CDN or WAF), but this address serves it too, so the protection in front can be bypassed |

The detail view shows a `curl --resolve` command that fetches the page from your own computer. Settings:
addresses per scan (40), requests per second (40), a time limit (20 minutes; what is not reached is
checked in a later scan) and whether the word list is used.

How to read an asset:

| Field | Meaning |
|---|---|
| Verified | It resolved in DNS. Unverified names were reported by a source but did not (yet) resolve |
| In scope / Out of scope / Excluded | Whether it matches your targets. A CDN name or an IP address a host points to is *out of scope* unless you add it as a target |
| Inactive | DNS said "no such name" in the configured number of consecutive complete scans. It is kept for history and becomes active again if it returns |

### Alerts

The **Alerts** page lists the five changes that usually need a look right away, newest first:

| Alert | When it is raised |
|---|---|
| New open port | A port is open on a host whose ports were already scanned before and it was not open then |
| New IP address | A host that was already resolving now has an address it did not have before |
| New vulnerability | The vulnerability check reports a finding for the first time |
| HTTP status changed | A host answers with a different status code, starts answering, or stops |
| New subdomain | A hostname that was not known before |

Only what changes after a project's first scan is an alert (the first scan is the starting point), except
vulnerabilities, which are always reported. The buttons at the top show how many alerts of each kind there
were in the last 24 hours, in 7 days and in all; click one to see only that kind. Click a host for its details.

**Closing an alert.** When an alert is dealt with, press **Close** on its row and write the reason
(expected change, fixed, false alarm, …). It leaves the open list and the counts. The tab
**Closed (history)** lists every closed alert with the reason, who closed it and when; **Reopen** puts
one back. Closing needs the operator or administrator role and is recorded in the audit log. It does
not change the event behind the alert, which stays on the Events page.

The same alerts are sent to Telegram, Mattermost and webhook channels: the message after each scan starts
with a block **🚨 ALERTS** in this order, followed by **OTHER CHANGES**. What a channel receives still
follows its settings (Notifications page): its event types, its minimum severity — a changed status code
is "low" — and, for vulnerabilities, its own vulnerability threshold (default "medium", so informational
findings are not sent unless you lower it). On Telegram, new subdomains that resolve arrive as their own
messages instead of in the block.

## 8. What triggers a notification

One message per scan and channel, listing the changes that match the channel's filters: new subdomains,
assets that came back or disappeared, DNS records added or removed, IP address changes, scan and tool
failures. The first scan of a project does not notify unless you opted in. An unchanged scan sends nothing.

**Addresses behind a CDN are not a change.** A host behind a CDN or WAF (Cloudflare, Akamai,
ArvanCloud, ...) is given other addresses from the provider's pool all the time. When a host was
behind a CDN at the previous scan and still is, different A or AAAA records raise no event, no alert
and no message; the Assets page still shows the current addresses. A host that moves onto a CDN, or
off one (its own server becomes reachable directly), is reported as before.

**A closed port or a site that stopped answering is reported after repeated misses.** One scan in
which a port is not found, or a site does not answer, proves little: the host may have been busy or
the path to it interrupted. The closure is reported when the same thing was seen in as many scans
in a row as the project's "Inactive after" setting says (3 unless you changed it), the rule that
already held for a name that stops resolving. Until then the port stays in the host's list. Set
"Inactive after" to 1 in a project to be told at the first miss. A port that opens, and a site that
starts answering, are reported at once.

**A scan that was interrupted repeats cleanly.** When a worker stops in the middle of a scan
(a restart, an update, a crash), the scan runs again from the beginning, from the state the project
had before it. It reports what an uninterrupted scan would have reported, once. Alerts that the
interrupted run had already raised are written again by the new run; if you had closed one of them
in between, it is open again.

In projects that permit vulnerability checks:

- A **new subdomain** is announced together with its Nuclei report — every finding on it, whatever its
  severity, or "no findings", or "not checked" when the host did not answer HTTP or the check did not
  finish.
- Findings on hosts that are **not new** are sent once, when first seen, if they reach the channel's
  "Report vulnerabilities from" severity. This also applies to a project's first scan.
- A finding that several completed checks in a row no longer report is announced as "no longer found"
  (same severity rule).

### Vulnerability assessment report (project page)

Every project page has a **Vulnerability assessment report**: open findings by severity, findings you
accepted or marked false positive, the last assessment (when, with which Nuclei and template versions,
what it covered), **coverage** — how many in-scope hostnames were checked and, for the others, why not
(no web server, not verified, alias of a third-party service, check interrupted) — and the findings of
each host with description, references, template and versions. **Download report** gives the same as a
Markdown document. No findings on a host that was not checked is not a clean result; the report always
shows the difference.

Each hostname's detail view (Assets → click a name) has a **Vulnerability assessment** section with the
same status and that host's findings.

On a finding, operators can **Accept risk** or **Mark false positive** with a reason. The finding stays
recorded and keeps being checked, but no longer counts as open and is not announced again.

### Nuclei templates (Tools → Nuclei → "Nuclei templates")

Shows the installed engine and template versions, when the templates last changed and were last
checked, how many templates are catalogued and how many the current policy runs, and the whole
catalogue with search and filters by severity, protocol, category and tag. Each template says whether
it runs and, if not, why. Administrators can **Update templates now** and **Disable** or **Enable**
single templates. The policy itself (severities, required and excluded tags, disruptive templates,
update schedule, speed limits) is under Nuclei on the Tools page; a project can use its own policy
(project form → Discovery → Vulnerability template policy).

### Vulnerability checks (Nuclei)

Tick **Nuclei** on the Discovery step of the project form (new project wizard, or Edit); httpx is ticked
with it, because Nuclei checks the web servers httpx finds. What a project is permitted to do follows
from the tools you tick: there is no separate permission switch. Tools marked *active* or *vulnerability
checks* are never ticked by default. Each scan then ends with two more steps:

1. **Update templates** — the worker runs Nuclei's own template update before every check and records
   the result ("Templates are up to date (v…)", "updated from … to …"). The templates live in the
   `tooldata` volume. If the update fails (no route to GitHub) the check runs with the templates already
   installed and the scan is marked partially completed; with no templates at all the check is skipped.
   The Nuclei engine itself is fixed in the worker image and verified by checksum; it changes when the
   image is rebuilt with a new `NUCLEI_VERSION`.
2. **Check for vulnerabilities** — every in-scope, verified hostname that answered the HTTP probe is
   checked (each web address httpx found, up to six per host). Hosts on internal addresses are skipped
   unless `WATCHTOWER_ALLOW_INTERNAL_PROBE=true`. Hosts behind a CDN *are* checked: the web application
   is still yours.

Results are on the **Vulnerabilities** page (filter by project, severity, status, text) and in each
host's detail view. Settings are on the Tools page: informational templates (off by default), excluded
template tags (`dos`, `fuzz`, `intrusive` by default), request rate, concurrency and a time limit
(180 minutes by default; findings made before the limit are kept).

This step is slow and loud: roughly 3–4 minutes per web address on one CPU, thousands of requests each.
Use it only on systems you are authorized to test.

## 9. Operations

```sh
docker compose logs -f worker                 # what the worker is doing (JSON)
docker compose up -d --scale worker=3         # more scan capacity
docker compose down                           # stop (data is kept in volumes)
```

Limits live in `.env` (see `.env.example`): scans running at once, tools per scan, timeouts, CPU and
memory per container. A worker derives its scan slots from its own CPU and memory limits.

**Back up both volumes together**: `pgdata` (database) and `secrets` (database passwords and the master
key). Without the master key the stored API keys and notification secrets cannot be decrypted.
[`operations.md`](operations.md) has the procedure for backup, restore, upgrade and the usual faults.

### Worker usage limits (Workers page)

**Usage limits** on the Workers page sets how much work the workers take on. An administrator can change
it; everyone can see it. Leave a field empty to use the value the installation was started with.

| Setting | What it controls | A change applies |
|---|---|---|
| Scans at once, per worker | How many scans one worker runs at the same time; 0 = each worker decides from its CPU and memory | within a few seconds |
| Scans at once, all workers together | Upper bound over every worker; further scans wait in the queue | within a few seconds |
| Tools in parallel, per scan | How many subdomain sources one scan runs at once | to scans that start afterwards |
| Hostnames per scan | Upper bound on the hostnames one scan resolves and probes | to scans that start afterwards |
| Time limit per tool run | How long one run of a tool may take | to scans that start afterwards |
| Time limit per scan | The base time limit of a scan (probing and vulnerability checks add their own allowance) | to scans queued afterwards |

No restart is needed, and a scan that is already running finishes under the limits it started with. To
make the server work less, lower the scans at once and the tools in parallel; raise them when the server
has CPU and memory to spare (the Overview shows both). The CPU and memory a worker *container* may use
are not set here: they are in the `.env` file (`WATCHTOWER_WORKER_CPUS`, `WATCHTOWER_WORKER_MEMORY`) and
need the containers to be recreated.

## Troubleshooting

| Symptom | Likely cause |
|---|---|
| Scan stays *Queued* | No worker is running (`docker compose ps`), or the limit of running scans is reached (Workers page) |
| Tool shows *Not installed* | The worker image was not rebuilt: `docker compose up -d --build worker` |
| Every hostname stays *Unverified* | DNS resolution is not permitted (passive-only project), dnsx is disabled, or the configured resolvers do not answer — the scan is then *Partially completed* with a warning |
| "No hostname resolved … treated as a resolver failure" | The resolvers returned nothing at all. Watchtower refused to mark everything inactive; fix the resolvers |
| Test notification "blocked by network policy" | The destination resolves to an internal address that is not in `WATCHTOWER_NOTIFY_ALLOW_CIDRS` |
| DNS brute force finds nothing | Open **Tools → dnsx brute force → Details** and add your own word list (paste it or load a text file). If the scan page says names "only match the domain's wildcard answer", the domain answers for every name and guesses cannot be told apart from real hosts; rely on the passive tools there |
| crt.sh step failed | crt.sh is a free public service and is often overloaded. The scan continues with the other tools and asks again next time. Raise "Attempts" or the timeout on the Tools page if it happens often |
| Subfinder finds little | Most valuable sources need API keys (API Credentials page) |
