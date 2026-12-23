"""Read-only, revocable share links for collections."""
from django.urls import reverse

from tracker.models import Collection, Location, LocationReview, PrivateNote
from tracker.tests.helpers import AppTestCase


class CollectionShareTests(AppTestCase):
    def setUp(self):
        self.alice = self.make_user("alice")
        self.bob = self.make_user("bob")
        self.place = Location.objects.create(name="Blue Door", city="Portland", state="OR",
                                             latitude=45.5, longitude=-122.6, gluten_free="dedicated")
        LocationReview.objects.create(location=self.place, user=self.alice, rating=4, notes="Alice's words")
        PrivateNote.objects.create(location=self.place, user=self.alice, text="secret note")
        self.coll = Collection.objects.create(name="Portland trip", description="Spring", created_by=self.alice)
        self.coll.locations.add(self.place)

    def share(self):
        self.client.force_login(self.alice)
        self.client.post(reverse("collection_share", args=[self.coll.pk]))
        self.coll.refresh_from_db()
        self.client.logout()
        return reverse("collection_shared", args=[self.coll.share_token])

    def test_not_shared_by_default(self):
        self.assertIsNone(self.coll.share_token)

    def test_anyone_with_the_link_sees_places_without_signing_in(self):
        url = self.share()
        resp = self.client.get(url)
        self.assertEqual(resp.status_code, 200)
        html = resp.content.decode()
        for text in ("Portland trip", "Spring", "Blue Door", "Portland", "4.0", "Dedicated GF kitchen"):
            self.assertIn(text, html)

    def test_shows_no_usernames_reviews_or_notes(self):
        html = self.client.get(self.share()).content.decode()
        for text in ("alice", "Alice's words", "secret note", reverse("location_detail", args=[self.place.pk])):
            self.assertNotIn(text, html)

    def test_headers_keep_the_link_private_and_fresh(self):
        resp = self.client.get(self.share())
        self.assertEqual(resp["Cache-Control"], "no-store")
        self.assertIn("noindex", resp["X-Robots-Tag"])
        self.assertEqual(resp["Referrer-Policy"], "no-referrer")

    def test_stop_sharing_kills_the_link(self):
        url = self.share()
        self.client.force_login(self.alice)
        self.client.post(reverse("collection_unshare", args=[self.coll.pk]))
        self.client.logout()
        self.assertEqual(self.client.get(url).status_code, 404)

    def test_new_link_kills_the_old_one(self):
        old = self.share()
        new = self.share()
        self.assertNotEqual(old, new)
        self.assertEqual(self.client.get(old).status_code, 404)
        self.assertEqual(self.client.get(new).status_code, 200)

    def test_only_the_owner_can_share_or_unshare(self):
        self.client.force_login(self.bob)
        self.assertEqual(self.client.post(reverse("collection_share", args=[self.coll.pk])).status_code, 404)
        self.coll.refresh_from_db()
        self.assertIsNone(self.coll.share_token)
        url = self.share()
        self.client.force_login(self.bob)
        self.client.post(reverse("collection_unshare", args=[self.coll.pk]))
        self.assertEqual(self.client.get(url).status_code, 200)

    def test_share_needs_post(self):
        self.client.force_login(self.alice)
        self.assertEqual(self.client.get(reverse("collection_share", args=[self.coll.pk])).status_code, 405)

    def test_unknown_token_is_404(self):
        self.assertEqual(self.client.get("/s/nope/").status_code, 404)

    def test_owner_sees_the_link_on_the_collection_page(self):
        self.share()
        self.client.force_login(self.alice)
        html = self.client.get(reverse("collection_detail", args=[self.coll.pk])).content.decode()
        self.assertIn("/s/" + self.coll.share_token + "/", html)
        self.assertIn("Stop sharing", html)

    def test_link_not_shown_to_others_on_a_public_collection(self):
        self.share()
        self.coll.is_public = True
        self.coll.save()
        self.client.force_login(self.bob)
        html = self.client.get(reverse("collection_detail", args=[self.coll.pk])).content.decode()
        self.assertNotIn(self.coll.share_token, html)
