"""scripts/backup: nightly backups, rotation (max 3) and restore.

The rotation tests use stand-in pg_dump/pg_restore programs, so they run
anywhere with a POSIX shell. The round-trip test runs against a real
Postgres server when BACKUP_TEST_PGHOST is set (CI sets it); it creates and
drops its own database there.
"""
import os
import shutil
import subprocess
import tempfile
import time
import unittest
import uuid
from pathlib import Path

from django.conf import settings
from django.test import SimpleTestCase

SCRIPTS = Path(settings.BASE_DIR) / "scripts" / "backup"

FAKE_PG_DUMP = """#!/bin/sh
[ -n "${FAKE_PG_FAIL:-}" ] && { echo "pg_dump: connection failed" >&2; exit 1; }
for a in "$@"; do case "$a" in --file=*) echo "fake dump of $PGDATABASE" > "${a#--file=}" ;; esac; done
"""
FAKE_PG_RESTORE = "#!/bin/sh\nexit 0\n"


@unittest.skipUnless(shutil.which("sh") and shutil.which("tar"), "needs sh and tar")
class BackupRotationTests(SimpleTestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        bin_dir = self.tmp / "bin"
        bin_dir.mkdir()
        for name, body in (("pg_dump", FAKE_PG_DUMP), ("pg_restore", FAKE_PG_RESTORE)):
            (bin_dir / name).write_text(body)
            (bin_dir / name).chmod(0o755)
        self.backups = self.tmp / "backups"
        self.media = self.tmp / "media"
        (self.media / "photos").mkdir(parents=True)
        (self.media / "photos" / "a.jpg").write_bytes(b"jpeg")
        self.env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}",
                    "BACKUP_DIR": str(self.backups), "MEDIA_DIR": str(self.media),
                    "PGDATABASE": "waypoint"}

    def run_backup(self, **env):
        return subprocess.run(["sh", str(SCRIPTS / "backup.sh")], env={**self.env, **env},
                              capture_output=True, text=True)

    def saved(self):
        return sorted(p.name for p in self.backups.iterdir() if p.name.startswith("waypoint-"))

    def make_old(self, *stamps):
        for s in stamps:
            (self.backups / f"waypoint-{s}").mkdir(parents=True)

    def test_backup_has_database_media_and_info(self):
        r = self.run_backup()
        self.assertEqual(r.returncode, 0, r.stderr)
        [name] = self.saved()
        folder = self.backups / name
        self.assertEqual((folder / "db.dump").read_text(), "fake dump of waypoint\n")
        listing = subprocess.run(["tar", "-tzf", str(folder / "media.tar.gz")],
                                 capture_output=True, text=True).stdout
        self.assertIn("photos/a.jpg", listing)
        self.assertIn("database=waypoint", (folder / "INFO").read_text())

    def test_keeps_only_the_newest_three(self):
        self.make_old("20260101-033000", "20260102-033000", "20260103-033000")
        self.assertEqual(self.run_backup().returncode, 0)
        kept = self.saved()
        self.assertEqual(len(kept), 3)
        self.assertNotIn("waypoint-20260101-033000", kept)
        self.assertIn("waypoint-20260102-033000", kept)

    def test_more_than_three_is_capped_at_three(self):
        self.make_old("20260101-033000", "20260102-033000", "20260103-033000", "20260104-033000")
        self.assertEqual(self.run_backup(BACKUP_KEEP="10").returncode, 0)
        self.assertEqual(len(self.saved()), 3)

    def test_fewer_can_be_kept(self):
        self.make_old("20260101-033000", "20260102-033000")
        self.assertEqual(self.run_backup(BACKUP_KEEP="1").returncode, 0)
        self.assertEqual(len(self.saved()), 1)

    def test_failed_backup_never_removes_good_ones(self):
        self.make_old("20260101-033000", "20260102-033000", "20260103-033000")
        r = self.run_backup(FAKE_PG_FAIL="1")
        self.assertNotEqual(r.returncode, 0)
        self.assertEqual(len(self.saved()), 3)
        self.assertEqual([p.name for p in self.backups.iterdir() if p.name.endswith(".partial")], [])

    def test_backups_are_private_to_the_owner(self):
        self.run_backup()
        self.assertEqual(self.backups.stat().st_mode & 0o077, 0)
        [name] = self.saved()
        self.assertEqual((self.backups / name / "db.dump").stat().st_mode & 0o077, 0)

    def test_restore_refuses_without_confirmation(self):
        self.run_backup()
        r = subprocess.run(["bash", str(SCRIPTS / "restore.sh")], input="no\n",
                           env={**self.env, "RESTORE_NO_DOCKER": "1"}, capture_output=True, text=True)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("Cancelled", r.stdout)
        self.assertTrue((self.media / "photos" / "a.jpg").exists())


@unittest.skipUnless(os.environ.get("BACKUP_TEST_PGHOST") and shutil.which("pg_dump"),
                     "set BACKUP_TEST_PGHOST (and PGUSER/PGPASSWORD/PGPORT) to run against Postgres")
class BackupRoundTripTests(SimpleTestCase):
    """Real pg_dump -> damage -> restore.sh -> data is back."""

    def setUp(self):
        self.db = "wp_backup_test_" + uuid.uuid4().hex[:8]
        self.env = {**os.environ, "PGHOST": os.environ["BACKUP_TEST_PGHOST"], "PGDATABASE": self.db}
        self.psql("postgres", f"CREATE DATABASE {self.db}")
        self.addCleanup(self.psql, "postgres", f"DROP DATABASE IF EXISTS {self.db}")
        self.tmp = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.tmp)
        self.env.update(BACKUP_DIR=str(self.tmp / "backups"), MEDIA_DIR=str(self.tmp / "media"),
                        RESTORE_NO_DOCKER="1", RESTORE_YES="1")
        (self.tmp / "media").mkdir()

    def psql(self, db, sql):
        r = subprocess.run(["psql", "-v", "ON_ERROR_STOP=1", "-qtA", "-d", db, "-c", sql],
                           env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)
        return r.stdout.strip()

    def test_round_trip(self):
        self.psql(self.db, "CREATE TABLE place (name text); INSERT INTO place VALUES ('Blue Door'), ('Harbor')")
        (self.tmp / "media" / "a.jpg").write_bytes(b"photo")
        r = subprocess.run(["sh", str(SCRIPTS / "backup.sh")], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr)

        self.psql(self.db, "DELETE FROM place WHERE name = 'Harbor'")
        (self.tmp / "media" / "a.jpg").unlink()
        time.sleep(1)

        r = subprocess.run(["bash", str(SCRIPTS / "restore.sh")], env=self.env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stderr + r.stdout)
        self.assertEqual(self.psql(self.db, "SELECT string_agg(name, ',' ORDER BY name) FROM place"),
                         "Blue Door,Harbor")
        self.assertEqual((self.tmp / "media" / "a.jpg").read_bytes(), b"photo")
