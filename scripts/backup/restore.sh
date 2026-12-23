#!/usr/bin/env bash
# Restore Waypoint from a backup made by backup.sh. Run on the server, from
# the repository folder:
#
#   ./scripts/backup/restore.sh                    # newest backup
#   ./scripts/backup/restore.sh waypoint-20261223-033000
#
# What it does: stops the app, replaces the database with the backup's
# (everything since the backup is lost), moves the current data/media aside
# to data/media.before-restore-<time> and unpacks the backup's media, then
# starts the app again. It asks before changing anything.
#
# For testing without Docker, set RESTORE_NO_DOCKER=1 plus the libpq
# variables (PGHOST, PGUSER, PGDATABASE, ...) and MEDIA_DIR.
set -euo pipefail

REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BACKUP_DIR=${BACKUP_DIR:-$REPO/data/backups}
MEDIA_DIR=${MEDIA_DIR:-$REPO/data/media}
NO_DOCKER=${RESTORE_NO_DOCKER:-0}

if [ $# -ge 1 ]; then
  SRC="$1"
  [ -d "$SRC" ] || SRC="$BACKUP_DIR/$1"
else
  SRC=$(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'waypoint-*' 2>/dev/null | sort | tail -n 1)
fi
if [ -z "${SRC:-}" ] || [ ! -f "$SRC/db.dump" ]; then
  echo "No backup found${1:+ called $1}. Backups in $BACKUP_DIR:" >&2
  ls -1 "$BACKUP_DIR" 2>/dev/null | grep '^waypoint-' >&2 || echo "  (none)" >&2
  exit 1
fi

echo "Restore from: $SRC"
[ -f "$SRC/INFO" ] && sed 's/^/  /' "$SRC/INFO"
echo
echo "This REPLACES the current database and uploaded photos with this backup."
echo "Anything added since it was made will be lost (current photos are kept"
echo "aside in data/media.before-restore-*)."
if [ "${RESTORE_YES:-}" != "1" ]; then
  read -r -p "Type RESTORE to continue: " answer
  [ "$answer" = "RESTORE" ] || { echo "Cancelled."; exit 1; }
fi

if [ "$NO_DOCKER" = "1" ]; then
  pg_in() { "$@"; }
else
  cd "$REPO"
  # shellcheck disable=SC1091
  set -a; [ -f .env ] && . ./.env; set +a
  DB=${POSTGRES_DB:-waypoint}; U=${POSTGRES_USER:-tracker}
  pg_in()  { docker compose exec -T -e PGUSER="$U" -e PGDATABASE="$DB" db "$@"; }
  echo "==> Stopping the app"
  docker compose stop app
fi

echo "==> Restoring database"
# --clean --if-exists drops each object before recreating it; one
# transaction, so a failure leaves the current database untouched.
pg_in pg_restore --clean --if-exists --no-owner --no-privileges --single-transaction \
  --exit-on-error --dbname="${PGDATABASE:-$DB}" < "$SRC/db.dump"

if [ -f "$SRC/media.tar.gz" ]; then
  echo "==> Restoring media"
  if [ -d "$MEDIA_DIR" ]; then
    ASIDE="$MEDIA_DIR.before-restore-$(date +%Y%m%d-%H%M%S)"
    mv "$MEDIA_DIR" "$ASIDE"
    echo "    current media moved to $ASIDE"
  fi
  mkdir -p "$MEDIA_DIR"
  tar -xzf "$SRC/media.tar.gz" -C "$MEDIA_DIR"
  # The app container runs as appuser (uid 1000); keep files readable by it.
  if [ "$NO_DOCKER" != "1" ] && [ -n "${ASIDE:-}" ]; then
    chown -R --reference="$ASIDE" "$MEDIA_DIR" 2>/dev/null || true
  fi
fi

if [ "$NO_DOCKER" != "1" ]; then
  echo "==> Starting the app (it applies any newer migrations on start)"
  docker compose start app
fi
echo "Restore complete."
