# Backups

Waypoint backs itself up every night: a dump of the Postgres database plus a
copy of uploaded photos (`data/media`). The newest **3** backups are kept;
each new one removes the oldest.

## How it works

The `backup` service in `docker-compose.yml` starts with the app (`./rebuild.sh`
or `docker compose up -d`). Every night at `BACKUP_TIME` it runs
`scripts/backup/backup.sh`, which:

1. dumps the database with `pg_dump` (same Postgres version as the database),
2. checks the dump is complete by reading it back with `pg_restore --list`,
3. packs `data/media` into `media.tar.gz` and checks the archive,
4. only then names the backup `data/backups/waypoint-YYYYMMDD-HHMMSS/`,
5. removes the oldest backups beyond 3.

A failed run (database down, disk full) leaves the existing backups alone, so
you never lose a good backup to a bad night. Failures show in the service log.

Each backup folder holds `db.dump`, `media.tar.gz` and a small `INFO` file.
Backups contain everyone's data, including private notes and password hashes:
the folder is readable by its owner only (mode 700). Copy them off the server
somewhere equally private.

## Settings (`.env`)

| Variable | Default | Meaning |
|---|---|---|
| `BACKUP_TIME` | `03:30` | Time of the nightly backup (24-hour, `HH:MM`). |
| `TZ` | `UTC` | Time zone for `BACKUP_TIME`, e.g. `America/Chicago`. |
| `BACKUP_KEEP` | `3` | How many backups to keep: 1–3. Larger values are capped at 3. |

## Everyday commands

See when it last ran and whether it worked:

```bash
docker compose logs --tail 20 backup
```

List backups:

```bash
ls -l data/backups
```

Make a backup now (also rotates):

```bash
docker compose run --rm --entrypoint sh backup /scripts/backup.sh
```

## Restore

Restoring **replaces** the current database and photos with the backup's.
Anything added since that backup is lost. Current photos are moved aside to
`data/media.before-restore-<time>` rather than deleted.

From the repository folder on the server, restore the newest backup:

```bash
./scripts/backup/restore.sh
```

Or a specific one:

```bash
./scripts/backup/restore.sh waypoint-20261223-033000
```

The script shows the backup's details and asks you to type `RESTORE`. It then
stops the app, restores the database in a single transaction (if anything
fails, the current database is left as it was), unpacks the photos, and starts
the app again. If the backup is from an older version of Waypoint, the app
applies the newer migrations when it starts.

Once you're happy with the restore, delete the `data/media.before-restore-*`
folder.

### Moving to a new server

1. Copy a backup folder to the new server's `data/backups/`.
2. Set up Waypoint there as usual (`.env`, `./rebuild.sh`) so the database
   exists.
3. Run `./scripts/backup/restore.sh <folder name>`.

## Testing

`tracker/tests/test_backup.py` checks rotation (never more than 3, a failed
run keeps the old ones), permissions, and the restore prompt. With a Postgres
server available it also does a real backup, deletes data, restores and
checks the data is back:

```bash
BACKUP_TEST_PGHOST=127.0.0.1 PGUSER=postgres PGPASSWORD=postgres python manage.py test tracker.tests.test_backup
```

CI runs this against a Postgres 16 service on every push.
