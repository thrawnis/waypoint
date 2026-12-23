"""Visit history: private to its owner."""
import io
import json
import zipfile
from datetime import timedelta

from django.urls import reverse
from django.utils import timezone

from tracker.models import Location, Visit
from tracker.tests.helpers import AppTestCase


class VisitTests(AppTestCase):
    def setUp(self):
        self.alice = self.make_user("alice")
        self.bob = self.make_user("bob")
        self.place = Location.objects.create(name="Blue Door", latitude=45.5, longitude=-122.6)
        self.login(self.alice)

    def add(self, **data):
        return self.client.post(reverse("visit_add", args=[self.place.pk]), data)

    def test_i_was_here_today(self):
        resp = self.add(visited_on=timezone.localdate().isoformat())
        self.assertEqual(resp.status_code, 200)
        v = Visit.objects.get()
        self.assertEqual((v.user, v.location, v.visited_on), (self.alice, self.place, timezone.localdate()))
        self.assertIn('id="my-visits"', resp.content.decode())

    def test_another_day_with_note(self):
        day = timezone.localdate() - timedelta(days=30)
        self.add(visited_on=day.isoformat(), note="Birthday dinner")
        v = Visit.objects.get()
        self.assertEqual((v.visited_on, v.note), (day, "Birthday dinner"))

    def test_future_or_bad_dates_are_refused(self):
        for bad in ((timezone.localdate() + timedelta(days=5)).isoformat(), "nope", "1850-01-01"):
            resp = self.add(visited_on=bad)
            self.assertIn("in the future", resp.content.decode())
        self.assertFalse(Visit.objects.exists())

    def test_note_is_capped(self):
        self.add(visited_on=timezone.localdate().isoformat(), note="x" * 1000)
        self.assertEqual(len(Visit.objects.get().note), 280)

    def test_detail_page_shows_only_my_visits(self):
        Visit.objects.create(user=self.bob, location=self.place, visited_on=timezone.localdate(), note="bob was here")
        Visit.objects.create(user=self.alice, location=self.place, visited_on=timezone.localdate(), note="alice was here")
        html = self.client.get(reverse("location_detail", args=[self.place.pk])).content.decode()
        self.assertIn("alice was here", html)
        self.assertNotIn("bob was here", html)

    def test_cannot_delete_someone_elses_visit(self):
        v = Visit.objects.create(user=self.bob, location=self.place, visited_on=timezone.localdate())
        resp = self.client.post(reverse("visit_delete", args=[self.place.pk, v.pk]))
        self.assertEqual(resp.status_code, 404)
        self.assertTrue(Visit.objects.filter(pk=v.pk).exists())

    def test_delete_my_visit(self):
        v = Visit.objects.create(user=self.alice, location=self.place, visited_on=timezone.localdate())
        self.client.post(reverse("visit_delete", args=[self.place.pk, v.pk]))
        self.assertFalse(Visit.objects.exists())

    def test_history_page(self):
        today = timezone.localdate()
        Visit.objects.create(user=self.alice, location=self.place, visited_on=today, note="lunch")
        Visit.objects.create(user=self.alice, location=self.place, visited_on=today - timedelta(days=40))
        Visit.objects.create(user=self.bob, location=self.place, visited_on=today, note="bob's")
        resp = self.client.get(reverse("my_visits"))
        html = resp.content.decode()
        self.assertIn("lunch", html)
        self.assertNotIn("bob's", html)
        self.assertEqual(resp.context["total"], 2)
        self.assertEqual(resp.context["place_count"], 1)
        self.assertEqual(len(resp.context["months"]), 2)
        [p] = resp.context["places"]
        self.assertEqual((p["count"], p["last"]), (2, today.isoformat()))

    def test_empty_history(self):
        self.assertIn("No visits yet", self.client.get(reverse("my_visits")).content.decode())

    def test_visits_are_in_download_my_data(self):
        Visit.objects.create(user=self.alice, location=self.place, visited_on=timezone.localdate(), note="lunch")
        resp = self.client.get(reverse("download_my_data"))
        z = zipfile.ZipFile(io.BytesIO(b"".join(resp.streaming_content)))
        [v] = json.loads(z.read("visits.json"))
        self.assertEqual((v["place"], v["note"]), ("Blue Door", "lunch"))
        self.assertIn("visits.json", z.read("README.txt").decode())

    def test_requires_post(self):
        self.assertEqual(self.client.get(reverse("visit_add", args=[self.place.pk])).status_code, 405)
