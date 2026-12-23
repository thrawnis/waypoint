"""Places near me: the page carries the places; the browser does the rest."""
import json
import re

from django.urls import reverse

from tracker.models import Location, LocationReview
from tracker.tests.helpers import AppTestCase


class NearMeTests(AppTestCase):
    def setUp(self):
        self.user = self.make_user("alice")
        self.rated = Location.objects.create(name="Blue Door", latitude=45.52, longitude=-122.68,
                                             gluten_free="dedicated", city="Portland")
        LocationReview.objects.create(location=self.rated, user=self.user, rating=4)
        Location.objects.create(name="Nowhere", latitude=None, longitude=None)

    def places(self, html):
        m = re.search(r'<script id="near-places" type="application/json">(.*?)</script>', html, re.S)
        return json.loads(m.group(1))

    def test_page_lists_places_with_coordinates(self):
        self.login(self.user)
        html = self.client.get(reverse("near_me")).content.decode()
        places = self.places(html)
        self.assertEqual([p["name"] for p in places], ["Blue Door"])
        p = places[0]
        self.assertEqual(p["rating"], 4.0)
        self.assertEqual(p["gluten_free"], "dedicated")
        self.assertEqual(p["url"], reverse("location_detail", args=[self.rated.pk]))
        self.assertIn("js/near", html)

    def test_location_is_not_sent_to_the_server(self):
        self.login(self.user)
        html = self.client.get(reverse("near_me")).content.decode()
        script = html[html.index("function nearMe"):]
        script = script[:script.index("</script>")]
        for call in ("fetch(", "XMLHttpRequest", "htmx.ajax", "sendBeacon", "location.href"):
            self.assertNotIn(call, script)
        self.assertIn("never sent to the server", html)

    def test_gf_shortcut_preselects_filter(self):
        self.login(self.user)
        html = self.client.get(reverse("near_me") + "?gf=options").content.decode()
        self.assertIn("nearMe('options')", html)
        html = self.client.get(reverse("near_me") + "?gf=<x>").content.decode()
        self.assertIn("nearMe('')", html)

    def test_requires_sign_in(self):
        self.assertEqual(self.client.get(reverse("near_me")).status_code, 302)
