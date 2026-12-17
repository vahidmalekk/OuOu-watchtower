# Benchmark: checking an installation with one domain and one VPS

This is a test plan a person can follow. You build a target where you know the right answer in
advance, scan it with Watchtower, and compare what it reports with what you built.

- Every test has an ID, steps and an **Expected** result. Count a test as passed only when you saw
  the expected result yourself.
- Words in capitals are yours to replace: `YOURDOMAIN` (a domain you own), `VPS_IP` (the public
  address of the test VPS), `WT_IP` (the public address of the server Watchtower runs on).
- Run the parts in order. Allow about a day of work over two or three days: certificate logs and
  the "host gone" test need waiting.

> **Safety.** The target runs services that are weak on purpose (a database without a password, a
> public `.env` file). Use a new, empty VPS. The weak ports must be reachable only from `WT_IP`:
> step 1.3 sets that up and step 1.6 checks it. Only scan `YOURDOMAIN` and `VPS_IP`. Delete the VPS
> when you are finished.

The VPS commands below were written for Ubuntu 22.04/24.04 with Docker. They have not been run as
one script on a fresh machine by the authors: if a command fails on yours, adapt it and keep the
intent (the tables say what the target must offer).

## You need

- a domain you own, with access to its DNS records
- a VPS with a public IPv4 address (1 CPU, 1 GB RAM is enough)
- Watchtower installed, with an administrator account
- optionally: a Telegram bot and chat, a second computer on another network, a Cloudflare account
  (CDN test), an AI provider key (Part 9)

## Part 1: Build the target

### 1.1 DNS records (TTL 300)

| Name | Type | Value | Purpose |
|---|---|---|---|
| `YOURDOMAIN` | A | `VPS_IP` | the main site |
| `www`, `api`, `dev` | A | `VPS_IP` | common names, found by brute force |
| `app` | A | `VPS_IP` | base name for the alterx test |
| `app-dev` | A | `VPS_IP` | a variation of `app` |
| `bench-x7k2` | A | `VPS_IP` | a name no word list contains |
| `alias` | CNAME | `www.YOURDOMAIN` | alias handling |
| `old` | A | `VPS_IP` | deleted in Part 6 |
| `move` | A | `VPS_IP` | changed in Part 6 |
| `*.wild` | A | `VPS_IP` | wildcard zone (test D-6) |
| `noweb` | A | `203.0.113.10` | resolves, nothing answers there |

Do not create a record for `secret-admin`: that name exists only inside the web server (test V-1).
Optional: with DNS on Cloudflare, add `cdn` as an A record to `VPS_IP` with the proxy switched on.

### 1.2 Docker

```bash
ssh root@VPS_IP
curl -fsSL https://get.docker.com | sh
mkdir -p /opt/bench/site /opt/bench/staging /opt/bench/hidden && cd /opt/bench
```

### 1.3 Firewall for the weak services

Docker publishes ports past `ufw`, so use this rule (replace `WT_IP`). If your provider has its own
firewall, also allow 3306, 6379 and 11211 only from `WT_IP` there.

```bash
iptables -I DOCKER-USER -p tcp -m multiport --dports 3306,6379,11211 ! -s WT_IP -j DROP
apt-get install -y iptables-persistent && netfilter-persistent save
```

### 1.4 Web content

```bash
cd /opt/bench
cat > site/index.html <<'EOF'
<html><head><title>WT Benchmark Home</title></head><body><h1>Benchmark main site</h1></body></html>
EOF
mkdir -p site/.git
printf '[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote "origin"]\n\turl = https://example.com/bench/repo.git\n' > site/.git/config
printf 'APP_ENV=production\nAPP_KEY=base64:benchmarkbenchmarkbenchmark00000000000000000=\nDB_HOST=127.0.0.1\nDB_DATABASE=bench\nDB_USERNAME=bench\nDB_PASSWORD=not-a-real-password\n' > site/.env
cat > staging/index.html <<'EOF'
<html><head><title>WT Benchmark Staging 8080</title></head><body>staging</body></html>
EOF
cat > hidden/index.html <<'EOF'
<html><head><title>Hidden Admin Panel</title></head><body><h1>hidden admin panel</h1></body></html>
EOF
cat > nginx.conf <<'EOF'
server { listen 80 default_server; server_name _; root /srv/site; }
server { listen 80; server_name secret-admin.YOURDOMAIN; root /srv/hidden; }
server { listen 8080; server_name _; root /srv/staging; }
EOF
# Put your real domain into the file (replace bench.example with it):
sed -i "s/YOURDOMAIN/bench.example/" nginx.conf
```

### 1.5 Services

```bash
cd /opt/bench
docker run -d --name bench-web --restart unless-stopped -p 80:80 -p 8080:8080 \
  -v $PWD/nginx.conf:/etc/nginx/conf.d/default.conf:ro \
  -v $PWD/site:/srv/site:ro -v $PWD/staging:/srv/staging:ro -v $PWD/hidden:/srv/hidden:ro nginx:alpine
# Weak on purpose; reachable only from WT_IP because of step 1.3.
docker run -d --name bench-redis --restart unless-stopped -p 6379:6379 redis:7 --protected-mode no
docker run -d --name bench-memcached --restart unless-stopped -p 11211:11211 memcached:1.6
docker run -d --name bench-mysql --restart unless-stopped -p 3306:3306 -e MYSQL_ALLOW_EMPTY_PASSWORD=yes mysql:8
```

| Port | Service | Expected in Watchtower |
|---|---|---|
| 22 | SSH of the VPS | open, identified as OpenSSH |
| 80 | nginx, main site | open, HTTP 200, title "WT Benchmark Home" |
| 8080 | nginx, staging | open, HTTP 200, title "WT Benchmark Staging 8080" |
| 3306 | MySQL, root without password | open, finding "MySQL account without a password" |
| 6379 | Redis without password | open, finding "Redis answers without a password" |
| 11211 | Memcached | open, finding "Memcached answers to anyone" |
| 443 | nothing | closed |

### 1.6 Check the target

- `curl -s http://www.YOURDOMAIN/ | grep title` shows "WT Benchmark Home"
- `curl -s http://www.YOURDOMAIN/.git/config` shows `[core]`; `curl -s http://www.YOURDOMAIN/.env` shows `DB_PASSWORD`
- `curl -s -H "Host: secret-admin.YOURDOMAIN" http://VPS_IP/` shows "hidden admin panel"
- `curl -s http://VPS_IP:8080/ | grep title` shows "Staging 8080"
- **From a computer that is not `WT_IP`:** `nc -zv -w 5 VPS_IP 6379`, `... 3306` and `... 11211` must all
  fail or time out. If one connects, stop and fix step 1.3.

### 1.7 A name in certificate logs (optional, takes hours)

Add an A record `ct-only` to `VPS_IP`, then:

```bash
docker stop bench-web
docker run --rm -p 80:80 -v /opt/bench/le:/etc/letsencrypt certbot/certbot certonly --standalone \
  -d ct-only.YOURDOMAIN --agree-tos --register-unsafely-without-email -n
docker start bench-web
```

## Part 2: Installation and access

| ID | Steps | Expected |
|---|---|---|
| I-1 | Open the interface with `http://`. | Sent to `https://`. A certificate warning once is normal with the built-in certificate. |
| I-2 | Enter a wrong password 10 times, then the right one. | Login is refused for a while (at most 15 minutes). Audit Logs shows the failed logins. |
| I-3 | Create a viewer and an operator. Try the admin pages and starting a scan as each. | Viewer: reads only. Operator: starts scans and manages notifications, cannot open AI Providers, API Credentials or Audit Logs. |
| I-4 | Open **Tools**. | Every tool is listed; each that is a program shows **Installed** with a version. |
| I-5 | From outside: `nmap -Pn -p 22,80,443,5432,8080,8443,8090 WT_IP` | Only the web interface ports (and SSH) are open. 5432 and 8090 are closed or filtered. |
| I-6 | Try to create a project with `co.uk`, `10.0.0.0/8`, `127.0.0.1`, `example.com; rm -rf /`. | Each is refused with a clear message. |

## Part 3: Discovery

Prepare:

1. **Tools → naabu:** "Scan exactly these ports" = `21, 22, 80, 443, 2222, 3306, 6379, 8080, 11211`.
2. **Tools → dnsx brute force:** add `bench-x7k2` and `secret-admin` to "Your own word list".
3. **Tools → alterx:** "Variations to try per domain" = `50000` for this benchmark.
4. **Projects → New project** `Benchmark`: target `YOURDOMAIN`, highest permission level, all tools,
   "inactive after misses" = `2`. Wait for the first scan and note its start and end time.

| ID | Steps | Expected |
|---|---|---|
| D-1 | Look at the first scan. | **Completed** (or "Partially completed" only if a passive source was unreachable). No notification: the first scan is the starting point. |
| D-2 | **Assets**, this project. | `www`, `api`, `dev`, `app` and `bench-x7k2` are verified subdomains, found by dnsx-bruteforce. |
| D-3 | After `ct-only` is visible on crt.sh, scan. | `ct-only` is found by crt.sh or subfinder. |
| D-4 | Look for the domain and `alias`. | `YOURDOMAIN` is listed as **Root domain** with its own details. `alias` shows where it points. |
| D-5 | Open `noweb`. | Verified, address `203.0.113.10`, no HTTP answer, no open ports, no error. |
| D-6 | New project with target `wild.YOURDOMAIN`. | The scan says the domain has wildcard DNS; brute-force names "only match the domain's wildcard answer" and are discarded. No flood of assets. |
| D-7 | Open the **alterx** step. | Completed, with the number of variations built and checked. `app-dev` is found. alterx tries a random selection: allow up to three scans. |
| D-8 | Look for names not ending in `YOURDOMAIN`. | Marked out of scope; no port scan, probe or findings. |
| D-9 | (optional) Open `cdn`. | "Behind cloudflare"; port scan skipped with that reason; HTTP and vulnerability checks still run. |

## Part 4: Ports, services, web, screenshots

| ID | Steps | Expected |
|---|---|---|
| P-1 | Open the web host in **Assets**. | Open ports are exactly 22, 80, 3306, 6379, 8080, 11211. Not 21, 443, 2222. |
| P-2 | Same page. | HTTP 200, title "WT Benchmark Home", server nginx; the 8080 site with its own title. |
| P-3 | **Screenshots**. | Pictures of both sites showing your text. |
| P-4 | "Services on open ports". | 22 OpenSSH, 3306 MySQL, 6379 Redis, 11211 Memcached, with versions where Nmap reads one. |
| P-5 | **Vulnerabilities**. | "Redis answers without a password" (high), "Memcached answers to anyone" (medium), "MySQL account without a password" (critical). If one is missing, keep the script output from "What Nmap's checks reported". |
| P-6 | New project with the single target `VPS_IP`. | Same open ports and web pages; the PTR name of the address if one exists. |

## Part 5: Vulnerability checks and virtual hosts

| ID | Steps | Expected |
|---|---|---|
| N-1 | **Vulnerabilities**. | A finding about the exposed Git configuration at `/.git/config` and one about the exposed `.env` file. Exact names depend on the template version. |
| N-2 | Check three findings by hand with `curl`. | Each points at a URL or port that really exists on your VPS. |
| N-3 | **Decide → Accepted risk** on one finding, with a note. | Shown with your decision, not counted as open, not announced again. |
| N-4 | The project's assessment report. | A section per host, which hosts were checked, which were not and why; downloadable. |
| V-1 | The **Virtual hosts** step and the asset list. | `secret-admin.YOURDOMAIN` is found by the virtual host scan with the title "Hidden Admin Panel", although it has no DNS record. |

## Part 6: Change detection

Make these changes, wait 10 minutes for DNS, then start a scan.

```bash
docker run -d --name bench-new --restart unless-stopped -p 2222:80 nginx:alpine   # a port opens
docker stop bench-memcached                                                       # a port closes
rm /opt/bench/site/.env                                                           # a finding is fixed
```

DNS: add `new1` → `VPS_IP`, delete `old`, change `move` to `203.0.113.20`.

| ID | Expected |
|---|---|
| C-1 | `new1` is found once it is in your word list; one notification card for it. |
| C-2 | Alert and message: port 2222 opened, saying what answers on it. |
| C-3 | Event: port 11211 closed; the Memcached finding becomes resolved over the following scans. |
| C-4 | Alert: `move.YOURDOMAIN` now resolves to `203.0.113.20`. |
| C-5 | `old` stays active after one miss, becomes **inactive** after the second, with one alert. It is not deleted. |
| C-6 | The `.env` finding becomes resolved after several scans; it stays in the history. |
| C-7 | A scan with no change sends nothing and raises no alert. |
| C-8 | (optional) When Cloudflare answers with other addresses for `cdn`, no "now resolves to" message is sent. |

## Part 7: Notifications

| ID | Steps | Expected |
|---|---|---|
| T-1 | Add a Telegram channel, **Send test**. | The message arrives; the history says Delivered. |
| T-2 | Look at the messages of Part 6. | Each new or changed host is its own message, with buttons for details and the Nmap report. |
| T-3 | Put `ghost-name` in your word list without a DNS record; scan. | No message about it. |
| T-4 | Set "Report vulnerabilities from" to high; recreate the address project and scan twice. | Redis and MySQL findings are sent; the medium Memcached finding is not. |

## Part 8: Lists and scan control

| ID | Steps | Expected |
|---|---|---|
| U-1 | Use every filter, the search and the page numbers on each list page. | Results match; the page number survives a reload. |
| U-2 | **Assets → Export CSV**. | One line per asset, matching the page. |
| U-3 | Cancel a running scan. | Stops within a minute, marked Cancelled, no change alerts. |
| U-4 | Untick Amass in the project; scan. | No Amass step; the scan completes. |
| U-5 | Wait for the scheduled time. | A scan starts by itself. |
| U-6 | Light and dark theme, phone width. | Every page readable, no sideways scrolling. |

## Part 9: AI (optional)

| ID | Steps | Expected |
|---|---|---|
| A-1 | With no provider enabled: scan, open a finding and a host. | No AI step, button, label or warning anywhere. The Assistant page says it is an optional feature. |
| A-2 | **AI Providers → Configure**, paste the key, save. | A connection test runs and shows "Connection works" with the number of models. "Refused access (HTTP 403)" with a good key means the provider does not serve your server's location. |
| A-3 | **Assistant**: "Which hosts have a database port open to the internet?", then "What should I fix first?" | Answers name your real host and ports 3306 and 6379, and nothing that does not exist. Check every name and port against **Assets**. |
| A-4 | **Check with AI** on the `.git/config` and the Redis finding. | A verdict, a reason, how to confirm, how to fix. Both are real here, so "likely real" or "check by hand" is sensible. The finding itself does not change. |
| A-5 | **Check with AI** on the host's service scan. | A plain description per port and concerns that include the open database and cache ports. |
| A-6 | Scan, open **AI subdomain guesses**. | The number of names proposed and how many exist. Names that do not exist are never added. |
| A-7 | Store a wrong key, scan, restore the key. | The AI step is **skipped** with the reason; the scan still completes; no failure alert. |

## Part 10: Speed and load

Fill in from the scan page (each step shows its duration) and **Overview** (server resources).

| Measure | Result |
|---|---|
| Whole scan, first run | |
| Whole scan, later run without changes | |
| Subdomain sources together | |
| alterx with 50,000 and with 5,000 variations | |
| Resolve hostnames (dnsx) | |
| Port scan, 9 ports, and with "1000 most common ports" | |
| HTTP probe, virtual hosts, screenshots | |
| Service scan (Nmap) | |
| Vulnerability checks (Nuclei) | |
| Highest CPU and memory use | |
| Disk used after 10 scans | |

For comparison: on a domain with 139 known names, the alterx step took 2 minutes 41 seconds for
4,996 variations.

| ID | Steps | Expected |
|---|---|---|
| L-1 | Start scans of two projects at once. | Both complete (one may wait). A second scan of the same project cannot start while one runs. |
| L-2 | Set "Time limit per tool run" to 1 minute, scan, set it back. | Slow steps time out, the scan is "Partially completed", earlier results are kept, no host is wrongly marked gone. |

## Part 11: Recovery

| ID | Steps | Expected |
|---|---|---|
| R-1 | With no scan running, reboot the server. | All containers return; every project, asset, finding and setting is there. |
| R-2 | With no scan running: `git pull`, `docker compose up -d --build`. | As R-1; every container "Up". |
| R-3 | Stop `bench-web`, scan, start it, scan. | First: web ports closed, site not answering, hosts not deleted. Second: everything back, reported as changes. |

## Known behaviour that is not a bug

- The first scan of a project sends no notifications.
- A scan restarted in the middle (restart or update of Watchtower while it runs) can report false
  changes. Wait until no scan is running.
- A port or site that is briefly unreachable is reported on that scan and again when it returns.
- The browser warns about the certificate until you install a trusted one.
- AI opinions on Nuclei findings are formed without the page the scanner saw.
- alterx tries a random selection of its variations.
- A host changing from one CDN provider to another is not announced.

## Clean up

- Delete the benchmark projects; remove the test words from your word list.
- Set naabu's port list back to empty, alterx back to 5000, and the tool time limit back to 15 minutes.
- **Delete the test VPS** and the test DNS records, especially `*.wild`.
