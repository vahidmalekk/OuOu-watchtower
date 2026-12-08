# Watchtower test laboratory

An optional, isolated set of intentionally vulnerable applications and controlled services for
testing the whole Watchtower pipeline with the real tools: discovery, DNS changes, wildcard DNS, port
and HTTP discovery, HTTP status codes, Nuclei vulnerability assessment, deduplication, resolution and
reopening, project and asset reports, scheduling and notifications.

It is **not** part of a Watchtower installation. Nothing in Watchtower's own `docker-compose.yml`
refers to it, and it should run on a machine that holds nothing you care about.

## Isolation

- The lab publishes **no ports**. Everything lives on one Docker network (`watchtower-lab`,
  10.214.88.0/24). The only way in is a container attached to that network.
- `firewall.sh` adds one chain to Docker's `DOCKER-USER` chain that drops anything arriving from the
  Internet interface for a container (except `ALLOW_FROM`, empty by default). It does not touch the
  host's own rules or SSH. `lab.sh up` installs it first and refuses to start anything without it;
  `watchtower-lab-firewall.service` re-applies it at boot before Docker starts.
- Watchtower reaches the lab through a throwaway copy of itself started by
  `./lab.sh watchtower up`, whose worker is attached to the lab network. Its UI listens on
  `127.0.0.1:8080` of the lab host only (reach it with `ssh -L 8081:127.0.0.1:8080 …`).
- The vulnerable containers can open outbound connections (Docker cannot publish nothing *and*
  block egress on a user network without extra rules); they hold no secrets and no real data.

## What is in it

| Hostname (`*.vulnlab.test`) | What answers | Purpose |
|---|---|---|
| `httpd` | Apache httpd 2.4.49, configured as in Vulhub `httpd/CVE-2021-41773` | path traversal |
| `grafana` | `vulhub/grafana:8.2.6` | CVE-2021-43798 |
| `thinkphp` | `vulhub/thinkphp:5.0.23` | remote code execution |
| `flink` | `vulhub/flink:1.11.2` | CVE-2020-17519 |
| `exposed`, `staging` (changed zone only) | nginx serving `/.git/config` and `/.env` | exposure findings |
| `clean` | nginx with security headers, nothing exposed | negative control |
| `ok` `www` `moved` `denied` `missing` `broken` | fixed 200 / 200 / 301 / 403 / 404 / 500 | HTTP status and filters |
| `mail` | Redis on 6379, no web server | port discovery, "not checked" coverage |
| `old`, `moving`, `new` | differ between the two zone files | removed, moved and new hosts |
| `*.wildlab.test` | wildcard DNS | no phantom assets |

A gateway (HAProxy, 10.214.88.80) routes by Host header and forwards paths byte for byte. DNS is
CoreDNS on 10.214.88.53, authoritative for the two zones and refusing everything else.

## Use

```sh
cp lab.env.example lab.env            # set LAB_IFACE
./lab.sh up clean exposed redis httpd grafana thinkphp   # start only what a test needs
./lab.sh status                       # containers, memory, firewall
./lab.sh down flink                   # stop one environment; ./lab.sh down all stops everything
./lab.sh zone changed                 # switch DNS: new and staging appear, old disappears, moving moves

# Watchtower's docker-compose.yml goes into ./watchtower/, its three images must be loaded locally
WATCHTOWER_VERSION=<tag> ./lab.sh watchtower up
WATCHTOWER_VERSION=<tag> ./lab.sh matrix        # runs everything, writes MATRIX.md and sample-report.md
```

Each environment is a Compose profile with its own memory limit, so they can be started and stopped
independently on a small host. The whole set needs about 1.5 GiB without Flink.

## Test matrix

`expected.json` says what should be found; `run_matrix.py` drives real scans through Watchtower's
API, reads back what Watchtower recorded and writes `MATRIX.md` (expected, actual, PASS/FAIL). It
fabricates nothing: if a template does not detect an application, the row says FAIL with what was
actually found. Re-run it after every change to the scan pipeline, the Nuclei adapter or the
template policy. The run needs a freshly created test Watchtower
(`./lab.sh watchtower down && ./lab.sh watchtower up`).

## Notes

- Images come from Docker Hub (`vulhub/*`, `httpd:2.4.49`, `haproxy`, `coredns`, `redis`, nginx).
  If the lab host cannot reach Docker Hub, load them with `docker save | docker load` from a machine
  that can.
- The applications are real and really vulnerable. Do not publish their ports, do not put the lab on
  a network you share, and stop it when you are done: `./lab.sh down all`.
- Vulhub (https://github.com/vulhub/vulhub) is MIT licensed; `envs/httpd-cve-2021-41773/Dockerfile`
  reproduces its configuration for that environment.
