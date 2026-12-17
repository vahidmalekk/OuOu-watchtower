#!/bin/sh
# Backs up what cannot be recreated: the database and the secrets (master key, database passwords).
# Online: scans may keep running. Usage: scripts/backup.sh [destination-directory]
# The result contains the master key AND the data it protects: keep it off this host and encrypted.
# Restore: docs/operations.md. tooldata (Nuclei templates) is left out: it is downloaded again.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
cd "$ROOT"
umask 077
DEST_BASE=${1:-$ROOT/backups}
STAMP=$(date -u +%Y%m%dT%H%M%SZ)
OUT="$DEST_BASE/watchtower-backup-$STAMP"
dc() { docker compose "$@"; }

PG=$(dc ps -q postgres)
[ -n "$PG" ] || { echo "the postgres container is not running" >&2; exit 1; }
mkdir -p "$OUT"

# Space: refuse when the destination has less than twice the database size free.
DBSIZE_KB=$(dc exec -T postgres psql -U watchtower_owner -d watchtower -Atc \
  "SELECT pg_database_size('watchtower') / 1024")
FREE_KB=$(df -Pk "$OUT" | awk 'NR==2 {print $4}')
[ "$FREE_KB" -gt $((DBSIZE_KB * 2)) ] || { echo "not enough free space in $DEST_BASE" >&2; exit 1; }

# 1. Database: custom format (compressed, restorable selectively), one consistent snapshot.
dc exec -T postgres pg_dump -U watchtower_owner -d watchtower --format=custom --no-password \
  > "$OUT/watchtower.dump.partial"
# 2. Prove the archive is readable before calling it a backup.
dc exec -T postgres pg_restore --list < "$OUT/watchtower.dump.partial" > "$OUT/dump-contents.txt"
mv "$OUT/watchtower.dump.partial" "$OUT/watchtower.dump"

# 3. Secrets and TLS: tar each mount through a throwaway container (no network, read-only source).
#    The image is the one postgres already runs, so nothing has to be pulled.
IMAGE=$(docker inspect --format '{{.Config.Image}}' "$PG")
mount_source() { # $1 container id, $2 destination path -> volume name or host path
  docker inspect --format \
    "{{range .Mounts}}{{if eq .Destination \"$2\"}}{{if eq .Type \"volume\"}}{{.Name}}{{else}}{{.Source}}{{end}}{{end}}{{end}}" "$1"
}
tar_mount() { # $1 volume name or host path, $2 output file
  docker run --rm --network none --read-only --user 0:0 --cap-drop ALL --cap-add DAC_READ_SEARCH \
    --security-opt no-new-privileges --entrypoint tar -v "$1":/src:ro "$IMAGE" -C /src -cf - . > "$2"
}
SECRETS_SRC=$(mount_source "$PG" /run/watchtower-secrets)
[ -n "$SECRETS_SRC" ] || { echo "could not find the secrets mount" >&2; exit 1; }
tar_mount "$SECRETS_SRC" "$OUT/secrets.tar"
tar -tf "$OUT/secrets.tar" | grep -q 'master_key$' || { echo "master_key is not in the secrets archive" >&2; exit 1; }
FE=$(dc ps -q frontend || true)
if [ -n "$FE" ]; then
  TLS_SRC=$(mount_source "$FE" /var/lib/watchtower-tls)
  [ -z "$TLS_SRC" ] || tar_mount "$TLS_SRC" "$OUT/tls.tar"     # optional: the certificate can be regenerated
fi

# 4. Host-side configuration (no secrets in a default .env, but it defines how the stack is run).
[ ! -f .env ] || cp .env "$OUT/env"
[ ! -f docker-compose.override.yml ] || cp docker-compose.override.yml "$OUT/"

# 5. What this backup is: needed to choose the right code for a restore.
{
  echo "created_utc=$STAMP"
  echo "git_commit=$(git rev-parse HEAD 2>/dev/null || echo unknown)"
  echo "schema_version=$(dc exec -T postgres psql -U watchtower_owner -d watchtower -Atc \
    'SELECT max(version_id) FROM goose_db_version WHERE is_applied')"
  echo "postgres_image=$IMAGE"
  for t in users projects assets scans events vulnerabilities; do
    echo "rows_$t=$(dc exec -T postgres psql -U watchtower_owner -d watchtower -Atc "SELECT count(*) FROM $t" 2>/dev/null || echo n/a)"
  done
} > "$OUT/MANIFEST"
( cd "$OUT" && sha256sum watchtower.dump secrets.tar > SHA256SUMS )
echo "backup written to $OUT"
echo "copy it off this host; anyone holding secrets.tar and watchtower.dump can read every stored credential"
