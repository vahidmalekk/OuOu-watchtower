# Operating Watchtower

Backup, restore, upgrade, rollback, monitoring, logs, troubleshooting and upkeep of an installation
that runs with the Docker Compose file of this repository.

> **How far this has been tested.** The commands come from reading the Compose file, the images and
> the code. `scripts/backup.sh` has been checked for syntax only, and the restore procedures have
> **not been run** from start to finish. Run the restore drill in section 3 once, on your own
> installation, before you rely on a backup. It uses a separate Compose project and touches nothing of
> the running one.

## 1. What holds the state

| Where | What | Lost without it |
|---|---|---|
| volume `pgdata` | The PostgreSQL database: accounts, projects, inventory, scans, events, findings, settings, encrypted secrets | Everything |
| volume `secrets` | `master_key` (decrypts stored API keys, channel secrets and AI keys), the two database passwords, the first-run setup code | With the database but without `master_key`: every stored credential is unreadable and has to be entered again |
| volume `tls` | The self-signed certificate the front end created | Nothing: a new one is created; browsers warn once more |
| volume `tooldata` | Nuclei templates and their index | Nothing: downloaded again before the next vulnerability check |
| `.env`, `docker-compose.override.yml` | How this installation is run (ports, limits, addresses) | Has to be written again |
| `deploy/tls/` | Your own certificate, if you supplied one | Yours to keep a copy of |

The database and the `secrets` volume belong together. A backup of one without the other is half a backup.

## 2. Backup

```sh
scripts/backup.sh /path/outside/this/host    # default: ./backups (not in Git)
```

It runs while Watchtower runs. It writes a directory `watchtower-backup-<UTC time>` with:

- `watchtower.dump`: `pg_dump` in custom format, one consistent snapshot, checked with `pg_restore --list`;
- `secrets.tar`: the `secrets` volume, including `master_key`;
- `tls.tar`: the certificate volume (optional);
- `env`, `docker-compose.override.yml`: host-side settings, when present;
- `MANIFEST`: time, Git commit, schema version, row counts; `SHA256SUMS`.

Points to know:

- **The backup holds the key and the data it protects.** Anyone who has `secrets.tar` and
  `watchtower.dump` can read every stored credential. Move it off the host and encrypt it.
- It refuses to start when the destination has less than twice the database size free.
- It never deletes old backups. Decide on a retention yourself.
- Schedule it from the host (cron or a systemd timer), outside the hours with the heaviest scans:
  `pg_dump` runs inside the database container's CPU and memory limits.
- The state saved before a running scan (`scan_snapshots`, an unlogged table) is not part of a dump
  in a useful way: a scan that was running at backup time starts again after a restore.

## 3. Restore drill (safe)

A separate Compose project on other ports, without a worker: nothing is scanned, no notification is
sent, and the Telegram bot of the real installation is not read by a second process. `B` is the
backup directory.

```sh
cd /opt/watchtower                      # a checkout of the commit named in $B/MANIFEST (git_commit), or newer
( cd "$B" && sha256sum -c SHA256SUMS )
P=watchtower-restore-drill
export WATCHTOWER_PORT=38080 WATCHTOWER_TLS=off WATCHTOWER_TLS_PORT=38443 WATCHTOWER_BIND_ADDRESS=127.0.0.1
export WATCHTOWER_VERSION=dev           # reuse the installed images; do not build
export WATCHTOWER_SECRETS_DIR= WATCHTOWER_PUBLIC_URL=   # never the production secrets directory or URL
dcr() { docker compose -p "$P" "$@"; }

# 1. Secrets first. If the stack starts without them, init generates NEW ones and the data stays unreadable.
docker volume create --label com.docker.compose.project="$P" --label com.docker.compose.volume=secrets "${P}_secrets"
docker run --rm -i --network none --user 0:0 --cap-drop ALL --cap-add CHOWN --cap-add FOWNER --cap-add DAC_OVERRIDE \
  --entrypoint tar -v "${P}_secrets":/dst postgres:18.7-alpine -C /dst -xpf - < "$B/secrets.tar"

# 2. An empty database server (init sees the restored secrets and leaves them alone).
dcr up -d --no-build postgres
dcr exec -T postgres pg_isready -h 127.0.0.1 -U watchtower_owner -d watchtower   # repeat until it answers

# 3. Data. Privileges are skipped on purpose: the application role does not exist yet, and migrate
#    creates it and re-grants everything on every run.
dcr exec -T postgres pg_restore -U watchtower_owner -d watchtower --no-privileges --exit-on-error \
  --single-transaction < "$B/watchtower.dump"

# 4. Everything except the worker and the browser: no scan starts, no notification is sent, the
#    production Telegram bot is not polled by a second reader.
dcr up -d --no-build --no-deps migrate
dcr up -d --no-build --no-deps api
dcr up -d --no-build --no-deps frontend

# 5. Checks.
dcr ps
dcr logs migrate | tail -3              # "migrations complete", schema_version as in MANIFEST or newer
dcr exec -T postgres psql -U watchtower_owner -d watchtower -Atc "SELECT count(*) FROM assets"   # compare with MANIFEST
# Sign in at http://127.0.0.1:38080 with an existing account; open API Credentials and Notifications:
# the entries must be listed. Decryption itself is only exercised by a worker, so the proof that the
# master key matches is step 6 of the real restore (send a test notification), not this drill.

# 6. Remove the drill. This deletes only the drill project's own containers, networks and volumes.
dcr down -v
```

If Compose refuses to start `api` under `--no-deps` because `migrate` "has not completed", start with
`dcr up -d --no-build --scale worker=0 --scale screenshot=0` instead. The scheduler in the drill's API
queues scans that are due; without a worker they stay queued and are removed with the drill.

## 4. Real restore

This replaces the data of an installation. On a new host, or an empty installation:

1. Check out the commit named in `MANIFEST` (`git_commit`), or a newer one. Never an older one: an
   older program does not start on a newer schema. Copy `env` to `.env` and read it through.
2. Restore `secrets.tar` into the volume `watchtower-easm_secrets` **before the first `docker compose up`**
   (step 1 of the drill with `P=watchtower-easm`). If the stack starts first, it creates new secrets and
   the restored data stays unreadable. Optionally restore `tls.tar` into `watchtower-easm_tls`, so the
   certificate that users already accepted stays the same.
3. `docker compose up -d --build postgres`, wait until it answers, then `pg_restore` as in step 3 of the drill.
4. `docker compose up -d`. The migration step creates the application role and applies newer migrations.
5. `docker compose exec api /usr/local/bin/watchtower healthcheck; echo $?` must print `0`.
6. Sign in, send a test message on a notification channel, and check
   `docker compose logs worker | grep -c "could not be decrypted"`: it must print `0`. This is the
   proof that the master key matches the data.
7. Expect, and tell the people who use it: scans that were running at backup time are queued again or
   failed; notifications that were waiting are sent now, possibly a second time; schedules that are
   due start at once.

## 5. Upgrade

```sh
scripts/backup.sh /path/outside/this/host
git pull
docker compose up -d --build
docker compose ps                         # api, frontend, screenshot, postgres: healthy
docker compose logs migrate | tail -3     # the schema version it ended on
```

What happens, in order: the images are built while the old stack still runs; the migration step runs
(migrations only ever go forward); the API is replaced (the interface answers 502 for a few seconds);
the worker is replaced.

- **Scans that are running are interrupted and start again.** Since schema version 20 a scan that
  starts again begins from the state saved before its first run, so it reports the changes an
  uninterrupted scan would have reported, no more and no fewer. It does start from the beginning: a
  long vulnerability check is repeated. Upgrade between scans when you can.
- Extra workers started with `--scale worker=N` are gone after `up`: pass `--scale` again.
- The logs of the replaced containers are deleted with them. Copy them first if you need them.

## 6. Rollback

There is no way back in place: migrations have no path down in the program, and an older program
refuses to start on a newer schema. Rolling back an upgrade means going back to the commit and the
data from before it:

```sh
docker compose stop frontend api worker screenshot
git checkout <git_commit from MANIFEST>
docker compose exec -T postgres dropdb   -U watchtower_owner --force watchtower
docker compose exec -T postgres createdb -U watchtower_owner -O watchtower_owner watchtower
docker compose exec -T postgres pg_restore -U watchtower_owner -d watchtower --no-privileges --exit-on-error \
  --single-transaction < "$B/watchtower.dump"
docker compose up -d --build
```

Everything stored since that backup is lost. This is the reason for step one of every upgrade.

## 7. When something is lost

| Lost | What to do |
|---|---|
| The whole host | Real restore (section 4) on a new host from the last backup |
| The database only (`pgdata`) | `pg_restore` into an empty database, as in section 4 from step 3; keep the `secrets` volume |
| The `secrets` volume, database intact | Restore `secrets.tar`. Without a copy of `master_key`: the installation works, but every API key, channel secret and AI key must be entered again, and the database passwords must be reset (the local socket in the database container needs no password: `docker compose exec postgres psql -U watchtower_owner -c "ALTER ROLE ... PASSWORD '...'"`) |
| The certificate (`tls`) | Nothing to do: a new one is created at the next start of the front end |
| Nuclei templates (`tooldata`) | Nothing to do: downloaded before the next vulnerability check |
| PostgreSQL crashed and came back | Nothing to do. A scan that was running starts again; because the saved pre-scan state does not survive a database crash, that one scan carries a warning and is marked partially completed |

## 8. Start, stop, restart

- **First start:** `init` creates missing secrets (it never overwrites one) → `postgres` → `migrate` →
  `api` and `worker` → `frontend`. The screenshot service starts on its own.
- **Database not reachable at start:** the API waits 60 s and the worker 90 s, then exit; the restart
  policy tries again.
- **Stop (`docker compose stop`, or SIGTERM):** the API stops accepting requests and finishes the open
  ones (20 s). The worker stops taking work, interrupts its scans and hands them back to the queue
  without using up one of their attempts; tools get SIGTERM, then SIGKILL after 5 s.
- **Killed worker (crash, out of memory, power):** its scans keep their lease for up to a minute; then
  the scheduler queues them again, up to the retry limit (`WATCHTOWER_SCAN_MAX_ATTEMPTS`, default 2),
  and after that fails them and puts the project back into the state before the scan.
- **Short database interruption:** running scans continue; they are given up only shortly before
  their lease (60 s) would run out.

## 9. Watching it

| What | Where | Meaning |
|---|---|---|
| Liveness | `GET /healthz` on the API container, port 8080 | The process answers |
| Readiness | `GET /readyz` on the API container (also what the container health check calls) | Database reachable and schema at the version this program expects |
| Metrics | `GET /metrics` on port 9090 of the API container (Prometheus format) | Requests by route, method and status class; request duration; database pool; Go runtime. Not published by Compose and not proxied by the front end: scrape it from a container on the `data` network |
| Workers | Workers page | Heartbeat, scan slots, detected tools and versions. The worker has no metrics endpoint and no container health check |
| Scheduler | Overview → platform health | Last scheduling pass |
| Host | Overview → CPU, memory, storage, disk I/O | Of the whole host, not of Watchtower alone. Nothing notifies you when the disk fills: watch it from outside |
| Scans | Scans page; `SCAN_FAILED` and `TOOL_FAILED` events | A failed step is named with its last error output |
| Notifications | Notifications → delivery history | State per message and, for Telegram, per recipient. A message is tried again for about three hours, then marked `DEAD` |

There are no metrics yet for scans, tools or deliveries; they are on the roadmap.

## 10. Logs

Every process writes one JSON object per line to standard output; Docker keeps three files of 10 MB
per container (`docker compose logs -f api worker`). Secrets are removed before a line is written;
questions to and answers from the AI assistant are never logged.

Common fields: `time`, `level` (`DEBUG`, `INFO`, `WARN`, `ERROR`), `msg`, and where they apply
`correlation_id` (one per HTTP request; also in the audit log), `scan_id`, `project_id`, `worker_id`,
`tool_id`, `module_id`, `delivery_id`, `channel_id`, `message_id`. `WATCHTOWER_LOG_LEVEL` sets the level.

| `msg` | Level | Meaning | Fields to look at |
|---|---|---|---|
| `http request` | INFO | One API request | `method`, `route`, `status`, `duration_ms`, `correlation_id` |
| `scan started` / `scan finished` | INFO | A worker began or ended a scan | `scan_id`, `attempt`, `state`, `duration_ms` |
| `tool finished` | INFO | One step of a scan | `tool_id`, `input`, `state`, `findings`, `rejected`, `exit_code`, `duration_ms` |
| `scan warning` | WARN | Something reduced what a scan could conclude | `warning` |
| `scan started again from the state saved before its first run` | INFO | A scan was interrupted and is being repeated cleanly | `scan_id`, `attempt` |
| `scan requeued: its worker stopped responding` | WARN | The scheduler took a scan back from a lost worker | `scan_id` |
| `scan failed: worker lost and retry limit reached` | ERROR | A scan was given up; the project is back in the state before it | `scan_id`, `project_id` |
| `scan stopped: its lease could not be renewed in time` | WARN | The database was unreachable for most of a minute | `scan_id`, `error` |
| `scan result could not be saved; trying again` | WARN | A database fault at the end of a scan | `scan_id`, `error` |
| `notification not delivered` | WARN | One attempt failed | `delivery_id`, `state` (`FAILED` = will retry, `DEAD` = given up), `attempt`, `error` |
| `assistant answered` | INFO | An AI answer was written (never its text) | `provider`, `model`, `state`, `duration_ms` |
| `audit log write failed` | ERROR | An action was carried out but could not be recorded | `action`, `error` |
| `scheduler pass failed` | WARN | One scheduling pass did not complete | `error` |

**Shipping logs to Splunk or another collector:** the lines are plain JSON, so a forwarder that reads
Docker's `json-file` logs, or Docker's `splunk` logging driver set in a Compose override, needs no
parsing rules beyond JSON (`sourcetype=_json`). Index `scan_id`, `project_id`, `correlation_id` and
`msg`. The audit trail is in the database (`audit_logs`, Audit Logs page), not in the log stream.

## 11. Troubleshooting

| What you see | Likely cause | What to do |
|---|---|---|
| The interface shows 502 for `/api/` | The API container is restarting or not ready | `docker compose ps`, `docker compose logs api | tail -50`; `/readyz` says whether it is the database or the schema version |
| The API logs "schema version … expected …" and is never ready | The program is older than the database (after a rollback of the code only) | Run the commit that matches the database, or restore the dump from before the upgrade |
| A scan stays "queued" | No worker is running, all scan slots are in use, or the limit of scans at once is reached | Workers page; `docker compose logs worker | tail`; limits on the Workers page |
| A scan ends "partially completed" | A step failed or timed out, or a warning was raised | Open the scan: the step and its last error output are shown; warnings are listed in the scan's statistics |
| A step shows "The tool is not installed on this worker" | The worker image was built without it (Nmap is optional) | Rebuild the worker image; Tools page shows what each worker detected |
| "No names from crt.sh / subdomain.center …" | The public service is overloaded or does not accept requests from this server's location | Nothing is lost: passive sources are asked again at the next scan |
| Notifications do not arrive | Channel disabled, destination refused by the outbound policy, wrong secret, or the service is down | Notifications → delivery history shows the error per attempt; "Test" sends one message now |
| "…secret could not be decrypted on this worker" | The worker has no `master_key`, or not the one the data was encrypted with | Restore the `secrets` volume the database belongs to |
| Sign-in answers "too many requests" for everybody | Behind another proxy all users share one address | Set `WATCHTOWER_TRUSTED_PROXIES` to the proxy's address, see `.env.example` |
| The only administrator is locked out | Repeated wrong passwords lock an account for up to 15 minutes | Wait; there is no reset command yet (listed in `docs/PRODUCTION_READINESS.md`) |
| Disk fills up | History is never deleted (observations, events, tool runs, deliveries), plus Docker images and build cache | Section 12 |
| Vulnerability checks never finish | One web address takes minutes on one CPU; many addresses take hours | Raise the scan time limit on the Workers page, give the worker more CPU, or narrow the template policy |

## 12. Upkeep

- **Database growth.** Nothing is deleted except with its project. `observations` gains one row per
  resolved host and scan, `events` one per change, `tool_executions` about 30 per scan. Watch the
  size (`SELECT pg_size_pretty(pg_database_size('watchtower'))`). There is no retention job yet; when
  one is written, note that `events` is also what prevents a change from being announced twice.
- **Vacuum and statistics** are left to PostgreSQL's autovacuum, which is on by default.
- **Docker.** Each rebuild leaves the previous images behind. `docker image prune` removes the unused
  ones; do not prune volumes.
- **Certificate.** The self-signed certificate is renewed at a start of the front-end container when
  it has less than 30 days left. A container that runs for a year without a restart keeps an expired
  one: restart the front end.
- **Tools and templates.** Tool versions are pinned in `deploy/docker/Dockerfile.worker` and change
  only with a rebuild. Nuclei templates update themselves before each check and once a day.
- **Accounts.** Users are disabled, never deleted. Sessions end after 12 hours without use or 7 days.

## 13. Performance

- Scans: the Workers page sets scans at once, tools in parallel per scan, hosts per scan and the time
  limits, without a restart. CPU and memory of the worker container are in `.env`
  (`WATCHTOWER_WORKER_CPUS`, `WATCHTOWER_WORKER_MEMORY`).
- DNS: `dnsx` settings on the Tools page (concurrency, rate limit, own name servers first).
- Database: `WATCHTOWER_PG_CPUS`, `WATCHTOWER_PG_MEMORY` and the connection limits in `.env`.
- Measuring: `scripts/bench.sh` fills a throwaway database with synthetic data and measures the
  API; results and what they mean are in `docs/PERFORMANCE_REPORT.md`.
