#!/bin/sh
# One Waypoint backup: a pg_dump of the database plus a copy of uploaded
# media, checked, then the oldest backups beyond BACKUP_KEEP (max 3) removed.
#
# Runs inside the `backup` container (docker-compose.yml) every night, or by
# hand:  docker compose run --rm backup backup.sh
# Plain POSIX sh: works with Alpine's busybox and with dash/bash.
#
# Environment (all have defaults that match docker-compose.yml):
#   PGHOST PGPORT PGUSER PGPASSWORD PGDATABASE   standard libpq variables
#   BACKUP_DIR   where backups go            (/backups)
#   MEDIA_DIR    uploaded files to copy      (/media)
#   BACKUP_KEEP  how many backups to keep    (3; capped at 3)
set -eu

BACKUP_DIR=${BACKUP_DIR:-/backups}
MEDIA_DIR=${MEDIA_DIR:-/media}
KEEP=${BACKUP_KEEP:-3}
case "$KEEP" in ''|*[!0-9]*) echo "BACKUP_KEEP must be a number" >&2; exit 2 ;; esac
[ "$KEEP" -ge 1 ] || KEEP=1
[ "$KEEP" -le 3 ] || KEEP=3

log() { echo "[backup $(date '+%Y-%m-%d %H:%M:%S')] $*"; }

mkdir -p "$BACKUP_DIR"
# Backups hold everyone's data: only the owner may read them.
chmod 700 "$BACKUP_DIR"
umask 077

NAME="waypoint-$(date +%Y%m%d-%H%M%S)"
WORK="$BACKUP_DIR/.$NAME.partial"
rm -rf "$BACKUP_DIR"/.*.partial        # leftovers from an interrupted run
mkdir "$WORK"
trap 'rm -rf "$WORK"' EXIT INT TERM

log "dumping database ${PGDATABASE:-?} on ${PGHOST:-localhost}"
pg_dump --format=custom --no-owner --no-privileges --file="$WORK/db.dump"
# Proves the dump is complete and readable (pg_restore reads the whole TOC).
pg_restore --list "$WORK/db.dump" > /dev/null

if [ -d "$MEDIA_DIR" ]; then
  log "copying media from $MEDIA_DIR"
  tar -czf "$WORK/media.tar.gz" -C "$MEDIA_DIR" .
  tar -tzf "$WORK/media.tar.gz" > /dev/null
else
  log "no media folder at $MEDIA_DIR; skipping"
fi

{
  echo "created=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
  echo "database=${PGDATABASE:-}"
  echo "db_bytes=$(wc -c < "$WORK/db.dump" | tr -d ' ')"
  [ -f "$WORK/media.tar.gz" ] && echo "media_bytes=$(wc -c < "$WORK/media.tar.gz" | tr -d ' ')"
} > "$WORK/INFO"

# Only a complete, checked backup gets a real name, so a failed run can
# never push a good backup out of the rotation.
mv "$WORK" "$BACKUP_DIR/$NAME"
trap - EXIT INT TERM
log "saved $BACKUP_DIR/$NAME"

# Rotate: names sort by date, newest last; keep the newest $KEEP.
COUNT=$(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'waypoint-*' | wc -l | tr -d ' ')
if [ "$COUNT" -gt "$KEEP" ]; then
  find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'waypoint-*' | sort \
    | head -n "$((COUNT - KEEP))" | while IFS= read -r old; do
        log "removing old backup $(basename "$old")"
        rm -rf "$old"
      done
fi
log "done; keeping $(find "$BACKUP_DIR" -mindepth 1 -maxdepth 1 -type d -name 'waypoint-*' | wc -l | tr -d ' ') backup(s)"
