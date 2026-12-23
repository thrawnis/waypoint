"""Home-screen app (PWA): manifest, icons, iOS meta tags, service worker cache
rules, offline screen, cache headers.

The service worker and pwa.js logic is exercised in Node (tracker/tests/js/):
JsTests below renders the real /sw.js and runs those tests against it. They
are skipped, with a message, where Node isn't installed (e.g. the production
image); run them anywhere with Node 18+.
"""
import json
import re
import shutil
import subprocess
import tempfile
from pathlib import Path

from django.contrib.staticfiles import finders
from django.test import TestCase, override_settings
from django.urls import reverse
from PIL import Image

from tracker.tests.helpers import AppTestCase

JS_TESTS = Path(__file__).resolve().parent / "js"


def _precache(sw_text):
    return json.loads(re.search(r"const PRECACHE = (\[.*?\]);", sw_text).group(1))


class ManifestTests(TestCase):
    def setUp(self):
        self.manifest = json.loads(Path(finders.find("manifest.webmanifest")).read_text())

    def test_required_fields(self):
        m = self.manifest
        for key in ("id", "name", "short_name", "start_url", "scope", "theme_color", "background_color"):
            self.assertTrue(m.get(key), key)
        self.assertEqual(m["display"], "standalone")
        self.assertEqual(m["start_url"], "/")
        self.assertEqual(m["scope"], "/")
        self.assertRegex(m["theme_color"], r"^#[0-9a-f]{6}$")
        self.assertRegex(m["background_color"], r"^#[0-9a-f]{6}$")

    def test_icons_exist_at_their_declared_sizes(self):
        purposes = set()
        sizes = set()
        for icon in self.manifest["icons"]:
            path = finders.find(icon["src"].removeprefix("/static/"))
            self.assertIsNotNone(path, icon["src"])
            w, h = (int(n) for n in icon["sizes"].split("x"))
            with Image.open(path) as img:
                self.assertEqual(img.size, (w, h), icon["src"])
            purposes.add(icon["purpose"])
            sizes.add((icon["purpose"], w))
        self.assertIn(("any", 192), sizes)
        self.assertIn(("any", 512), sizes)
        self.assertIn(("maskable", 512), sizes)

    def test_apple_touch_icon_is_180_and_opaque(self):
        with Image.open(finders.find("icons/apple-touch-icon.png")) as img:
            self.assertEqual(img.size, (180, 180))
            self.assertEqual(img.mode, "RGB", "iOS turns transparent pixels black")


class IosMetaTagTests(AppTestCase):
    def setUp(self):
        self.html = self.client.get(reverse("login")).content.decode()

    def test_viewport_covers_the_screen_and_allows_zoom(self):
        viewport = re.search(r'<meta name="viewport" content="([^"]+)"', self.html).group(1)
        self.assertIn("viewport-fit=cover", viewport)
        self.assertNotIn("user-scalable=no", viewport)
        self.assertNotIn("maximum-scale", viewport)

    def test_home_screen_tags(self):
        for tag in (
            '<meta name="apple-mobile-web-app-capable" content="yes">',
            '<meta name="apple-mobile-web-app-title" content="Waypoint">',
            '<meta name="apple-mobile-web-app-status-bar-style"',
            'media="(prefers-color-scheme: light)"',
            'media="(prefers-color-scheme: dark)"',
            'rel="apple-touch-icon" sizes="180x180"',
            'rel="manifest"',
        ):
            self.assertIn(tag, self.html)

    def test_safe_area_insets_are_used(self):
        self.assertIn("env(safe-area-inset-top)", self.html)
        self.assertIn("env(safe-area-inset-bottom)", self.html)

    def test_service_worker_registration_follows_the_setting(self):
        with self.settings(PWA_ENABLED=True):
            html = self.client.get(reverse("login")).content.decode()
        self.assertIn("enabled: true", html)
        with self.settings(PWA_ENABLED=False):
            html = self.client.get(reverse("login")).content.decode()
        self.assertIn("enabled: false", html)

    def test_privacy_cover_only_for_signed_in_users(self):
        self.assertNotIn('id="privacy-cover"', self.html)
        self.login(self.make_user("alice"))
        html = self.client.get(reverse("help_page")).content.decode()
        self.assertIn('id="privacy-cover"', html)
        self.assertIn('id="update-notice"', html)


class ServiceWorkerTests(AppTestCase):
    def test_served_from_root_uncached(self):
        resp = self.client.get("/sw.js")
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp["Content-Type"], "application/javascript")
        self.assertEqual(resp["Cache-Control"], "no-cache")

    def test_precache_holds_only_static_files(self):
        precache = _precache(self.client.get("/sw.js").content.decode())
        self.assertTrue(precache)
        for url in precache:
            self.assertTrue(url.startswith("/static/"), url)
            for private in ("/api/", "/media/", "/accounts/", "/export", "/locations/"):
                self.assertNotIn(private, url)

    def test_offline_screen_is_built_in_and_holds_no_user_data(self):
        user = self.make_user("secretname")
        self.login(user)
        text = self.client.get("/sw.js").content.decode()
        self.assertIn("reach the server", text)
        self.assertIn("Try again", text)
        self.assertNotIn("secretname", text)
        self.assertNotIn("csrf", text.lower())

    def test_only_the_static_prefix_is_ever_cached(self):
        text = self.client.get("/sw.js").content.decode()
        self.assertIn("url.pathname.startsWith(STATIC_PREFIX)", text)
        self.assertEqual(text.count("cache.put("), 1)


class OfflinePageTests(TestCase):
    def test_public_and_not_stored(self):
        resp = self.client.get("/offline/")
        self.assertContains(resp, "reach the server")
        self.assertContains(resp, "Try again")
        self.assertEqual(resp["Cache-Control"], "no-store")


class CacheHeaderTests(AppTestCase):
    def test_pages_are_private_and_revalidated(self):
        self.login(self.make_user("bob"))
        resp = self.client.get(reverse("help_page"))
        self.assertEqual(resp["Cache-Control"], "private, no-cache")

    def test_views_that_set_their_own_header_keep_it(self):
        self.assertEqual(self.client.get("/sw.js")["Cache-Control"], "no-cache")


class JsTests(TestCase):
    """Runs tracker/tests/js/*.test.* in Node against the rendered worker."""

    def test_node_suite(self):
        node = shutil.which("node")
        if not node:
            self.skipTest("Node.js not installed; service worker / pwa.js tests not run")
        sw = self.client.get("/sw.js").content
        with tempfile.TemporaryDirectory() as tmp:
            sw_path = Path(tmp) / "sw.js"
            sw_path.write_bytes(sw)
            files = sorted(str(p) for p in JS_TESTS.glob("*.test.*"))
            proc = subprocess.run(
                [node, "--test", *files],
                env={"SW_PATH": str(sw_path), "PATH": "/usr/bin:/bin"},
                capture_output=True, text=True, timeout=120,
            )
        self.assertEqual(proc.returncode, 0, proc.stdout + proc.stderr)


class SelfHostedAssetsTests(AppTestCase):
    """CSS and JS libraries come from this site, not a CDN."""

    def test_no_third_party_scripts_or_styles_in_the_base_page(self):
        self.login(self.make_user("carl"))
        html = self.client.get(reverse("help_page")).content.decode()
        srcs = re.findall(r'<(?:script|link)[^>]+(?:src|href)="(https?://[^"]+)"', html)
        self.assertEqual(srcs, [])
        for path in ("css/app.css", "vendor/htmx.min.js", "vendor/alpine.min.js"):
            self.assertIn(path.split("/")[-1].split(".")[0], html)

    def test_built_css_has_the_classes_templates_use(self):
        css = Path(finders.find("css/app.css")).read_text()
        for cls in (".bg-brand", r".hover\:bg-brand-dark", r".z-\[2000\]", r".sm\:block", ".max-w-7xl"):
            self.assertIn(cls, css)

    def test_vendored_libraries_are_the_real_files(self):
        for name, marker in (("vendor/htmx.min.js", "htmx"), ("vendor/alpine.min.js", "Alpine")):
            text = Path(finders.find(name)).read_text()
            self.assertGreater(len(text), 20000, name)
            self.assertIn(marker, text)
