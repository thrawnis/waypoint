#!/bin/sh
# Runs backup.sh once a day at BACKUP_TIME (HH:MM, container time zone TZ,
# default 03:30). A failed backup is logged and retried the next night; it
# never stops the loop. Entry point of the `backup` service.
set -u
TIME=${BACKUP_TIME:-03:30}
case "$TIME" in
  [0-2][0-9]:[0-5][0-9]) ;;
  *) echo "BACKUP_TIME must look like 03:30" >&2; exit 2 ;;
esac
H=${TIME%:*}; M=${TIME#*:}
TARGET=$(( ${H#0} * 3600 + ${M#0} * 60 ))
HERE=$(dirname "$0")

echo "[backup] scheduled daily at $TIME (TZ=${TZ:-UTC}), keeping ${BACKUP_KEEP:-3}"
while :; do
  NOW=$(( $(date +%H | sed 's/^0//') * 3600 + $(date +%M | sed 's/^0//') * 60 + $(date +%S | sed 's/^0//') ))
  WAIT=$(( TARGET - NOW ))
  [ "$WAIT" -gt 0 ] || WAIT=$(( WAIT + 86400 ))
  sleep "$WAIT"
  sh "$HERE/backup.sh" || echo "[backup] FAILED; will try again tomorrow" >&2
  sleep 61   # don't run twice in the same minute
done
