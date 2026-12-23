"""Download my data / Delete my account."""
import io
import json
import shutil
import tempfile
import time
import zipfile
from pathlib import Path

from django.contrib.auth.models import User
from django.core.files.uploadedfile import SimpleUploadedFile
from django.test import override_settings
from django.urls import reverse
from PIL import Image

from tracker.models import (
    AuditLog, Collection, Connection, FriendGroup, FriendGroupMembership, GlutenFreeVote, Item,
    ItemReview, Location, LocationReview, Photo, PrivateNote,
)
from tracker.tests.helpers import TEST_PASSWORD, AppTestCase


def png_upload(name="p.png"):
    buf = io.BytesIO()
    Image.new("RGB", (8, 8), "red").save(buf, format="PNG")
    return SimpleUploadedFile(name, buf.getvalue(), content_type="image/png")


class MyDataBase(AppTestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media)
        override = override_settings(MEDIA_ROOT=self.media)
        override.enable()
        self.addCleanup(override.disable)

        self.admin = self.make_user("admin", is_staff=True)
        self.alice = self.make_user("alice")
        self.bob = self.make_user("bob")
        self.place = Location.objects.create(name="Blue Door", city="Portland", latitude=45.5, longitude=-122.6,
                                             created_by=self.alice)
        self.bobs_place = Location.objects.create(name="Harbor", created_by=self.bob)
        LocationReview.objects.create(location=self.place, user=self.alice, rating=4, notes="=cmd|' /C calc")
        LocationReview.objects.create(location=self.bobs_place, user=self.bob, rating=5, notes="Bob's review")
        LocationReview.objects.create(location=self.place, user=self.bob, rating=3, notes="for bob",
                                      submitted_by=self.alice)
        item = Item.objects.create(location=self.place, name="Pho")
        ItemReview.objects.create(item=item, user=self.alice, rating=5, notes="great", private_notes="ask for extra")
        PrivateNote.objects.create(location=self.place, user=self.alice, text="Alice's secret note")
        PrivateNote.objects.create(location=self.place, user=self.bob, text="Bob's secret note")
        GlutenFreeVote.objects.create(location=self.place, user=self.alice, agrees=True)
        c = Collection.objects.create(name="Trip", created_by=self.alice)
        c.locations.add(self.place)
        self.photo = Photo.objects.create(location=self.place, image=png_upload(), uploaded_by=self.alice,
                                          caption="front")
        self.bob_photo = Photo.objects.create(location=self.place, image=png_upload("b.png"), uploaded_by=self.bob)
        Connection.objects.create(user_low=self.alice, user_high=self.bob)


class DownloadMyDataTests(MyDataBase):
    def download(self):
        self.login(self.alice)
        resp = self.client.get(reverse("download_my_data"))
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/zip")
        self.assertIn("attachment", resp["Content-Disposition"])
        self.assertEqual(resp["Cache-Control"], "no-store")
        return zipfile.ZipFile(io.BytesIO(b"".join(resp.streaming_content)))

    def test_zip_has_everything_of_mine(self):
        z = self.download()
        names = set(z.namelist())
        for n in ("README.txt", "account.json", "place_reviews.json", "place_reviews.csv", "item_reviews.json",
                  "private_notes.json", "gluten_free_votes.json", "collections.json", "places_you_added.json",
                  "photos.json", "reviews_you_added_for_others.json"):
            self.assertIn(n, names)
        account = json.loads(z.read("account.json"))
        self.assertEqual(account["username"], "alice")
        self.assertEqual(account["linked_accounts"], ["bob"])
        self.assertEqual(json.loads(z.read("private_notes.json"))[0]["note"], "Alice's secret note")
        self.assertEqual(json.loads(z.read("item_reviews.json"))[0]["private_notes"], "ask for extra")
        self.assertEqual(json.loads(z.read("collections.json"))[0]["places"][0]["name"], "Blue Door")
        self.assertEqual(json.loads(z.read("reviews_you_added_for_others.json"))[0]["for"], "bob")
        [meta] = json.loads(z.read("photos.json"))
        self.assertEqual(meta["caption"], "front")
        self.assertEqual(z.read(meta["file"])[:8], b"\x89PNG\r\n\x1a\n")

    def test_nothing_of_other_peoples(self):
        z = self.download()
        everything = b"".join(z.read(n) for n in z.namelist() if not n.startswith("photos/")).decode()
        self.assertNotIn("Bob's secret note", everything)
        self.assertNotIn("Bob's review", everything)
        self.assertEqual(len([n for n in z.namelist() if n.startswith("photos/")]), 1)

    def test_no_secrets(self):
        z = self.download()
        account = z.read("account.json").decode()
        self.assertNotIn("pbkdf2", account)
        self.assertNotIn("password", account)

    def test_csv_cells_cannot_run_as_formulas(self):
        z = self.download()
        csv_text = z.read("place_reviews.csv").decode()
        self.assertIn("'=cmd", csv_text)

    def test_requires_sign_in(self):
        resp = self.client.get(reverse("download_my_data"))
        self.assertEqual(resp.status_code, 302)

    def test_page_shows_counts(self):
        self.login(self.alice)
        html = self.client.get(reverse("my_data")).content.decode()
        self.assertIn("1 private note", html)
        self.assertIn("1 photo you uploaded", html)
        self.assertIn("1 place you added", html)


class DeleteAccountTests(MyDataBase):
    def delete(self, user=None, **data):
        user = user or self.alice
        payload = {"confirm_username": user.username, "password": TEST_PASSWORD}
        payload.update(data)
        return self.client.post(reverse("delete_account"), payload)

    def test_deletes_my_content_and_keeps_shared_places(self):
        photo_path = Path(self.photo.image.path)
        self.assertTrue(photo_path.exists())
        self.login(self.alice)
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.delete()
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)
        self.assertFalse(User.objects.filter(username="alice").exists())
        self.assertNotIn("_auth_user_id", self.client.session)

        self.assertFalse(PrivateNote.objects.filter(text="Alice's secret note").exists())
        self.assertFalse(ItemReview.objects.exists())
        self.assertFalse(GlutenFreeVote.objects.exists())
        self.assertFalse(Collection.objects.exists())
        self.assertFalse(Photo.objects.filter(pk=self.photo.pk).exists())
        self.assertFalse(photo_path.exists())
        self.assertFalse(Connection.objects.exists())
        # Shared place stays, with no name attached; other people's things are untouched.
        self.place.refresh_from_db()
        self.assertIsNone(self.place.created_by)
        self.assertTrue(PrivateNote.objects.filter(text="Bob's secret note").exists())
        self.assertTrue(Photo.objects.filter(pk=self.bob_photo.pk).exists())
        self.assertTrue(Path(self.bob_photo.image.path).exists())
        # The review alice added for bob is bob's, so it stays.
        self.assertTrue(LocationReview.objects.filter(user=self.bob, notes="for bob").exists())
        self.assertTrue(AuditLog.objects.filter(detail__contains='Deleted their account "alice"').exists())

    def test_wrong_password_keeps_account(self):
        self.login(self.alice)
        self.delete(password="nope")
        self.assertTrue(User.objects.filter(username="alice").exists())

    def test_wrong_username_keeps_account(self):
        self.login(self.alice)
        self.delete(confirm_username="bob")
        self.assertTrue(User.objects.filter(username="alice").exists())

    def test_get_does_nothing(self):
        self.login(self.alice)
        self.assertEqual(self.client.get(reverse("delete_account")).status_code, 405)

    def test_last_admin_cannot_delete(self):
        self.login(self.admin)
        self.delete(user=self.admin)
        self.assertTrue(User.objects.filter(username="admin").exists())

    def test_admin_can_delete_when_another_admin_exists(self):
        self.make_user("admin2", is_staff=True)
        self.login(self.admin)
        self.delete(user=self.admin)
        self.assertFalse(User.objects.filter(username="admin").exists())

    def test_group_left_empty_is_removed_others_stay(self):
        solo = FriendGroup.objects.create(name="Solo")
        FriendGroupMembership.objects.create(group=solo, user=self.alice)
        shared = FriendGroup.objects.create(name="Shared")
        FriendGroupMembership.objects.create(group=shared, user=self.alice)
        FriendGroupMembership.objects.create(group=shared, user=self.bob)
        self.login(self.alice)
        self.delete()
        self.assertFalse(FriendGroup.objects.filter(name="Solo").exists())
        self.assertEqual(FriendGroup.objects.get(name="Shared").member_count, 1)

    def test_sso_only_account_must_have_signed_in_recently(self):
        self.alice.set_unusable_password()
        self.alice.save()
        self.client.force_login(self.alice)
        session = self.client.session
        session["signed_in_at"] = int(time.time()) - 3600
        session.save()
        self.delete(password="")
        self.assertTrue(User.objects.filter(username="alice").exists())

        session = self.client.session
        session["signed_in_at"] = int(time.time()) - 60
        session.save()
        self.delete(password="")
        self.assertFalse(User.objects.filter(username="alice").exists())

    def test_sign_in_records_time(self):
        self.login(self.alice)
        self.assertAlmostEqual(self.client.session["signed_in_at"], time.time(), delta=5)
