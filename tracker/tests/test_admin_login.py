"""Django admin must not have its own password-only way in."""
from django.contrib.auth.models import User
from django.test import override_settings
from django.urls import reverse

from tracker.models import TOTPDevice
from tracker.tests.helpers import TEST_PASSWORD, AppTestCase


class AdminLoginTests(AppTestCase):
    def setUp(self):
        self.admin = self.make_user("boss", is_staff=True)   # has a confirmed TOTP device

    def test_admin_login_page_sends_you_to_waypoint_sign_in(self):
        resp = self.client.get("/admin/login/?next=/admin/tracker/location/")
        self.assertEqual(resp.status_code, 302)
        self.assertEqual(resp["Location"], "/accounts/login/?next=/admin/tracker/location/")

    def test_admin_index_redirects_anonymous_users_to_waypoint_sign_in(self):
        resp = self.client.get("/admin/", follow=True)
        self.assertEqual(resp.redirect_chain[-1][0], "/accounts/login/?next=/admin/")

    def test_posting_a_password_to_admin_login_does_not_sign_in(self):
        self.client.post("/admin/login/", {"username": "boss", "password": TEST_PASSWORD})
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_waypoint_sign_in_still_asks_for_the_second_factor(self):
        resp = self.client.post(reverse("login") + "?next=/admin/",
                                {"username": "boss", "password": TEST_PASSWORD, "next": "/admin/"})
        self.assertRedirects(resp, reverse("two_factor_verify"), fetch_redirect_response=False)
        self.assertNotIn("_auth_user_id", self.client.session)

    def test_fully_signed_in_admin_can_use_django_admin(self):
        self.login(self.admin)
        self.assertEqual(self.client.get("/admin/").status_code, 200)

    def test_admin_without_two_factor_is_sent_to_set_it_up(self):
        TOTPDevice.objects.filter(user=self.admin).delete()
        self.login(self.admin)
        resp = self.client.get("/admin/")
        self.assertRedirects(resp, reverse("two_factor_setup"), fetch_redirect_response=False)

    def test_non_staff_user_is_refused_not_looped(self):
        self.login(self.make_user("pleb"))
        resp = self.client.get("/admin/", follow=True)
        self.assertEqual(resp.status_code, 403)

    def test_offsite_next_is_ignored(self):
        resp = self.client.get("/admin/login/?next=https://evil.example/")
        self.assertEqual(resp["Location"], "/accounts/login/?next=/admin/")

    @override_settings(OIDC_ENABLED=True, OIDC_DISABLE_LOCAL_LOGIN=True, OIDC_ISSUER="https://a.example",
                       OIDC_CLIENT_ID="c", OIDC_CLIENT_SECRET="s", OIDC_PROVIDER_NAME="Authelia")
    def test_sso_only_mode_has_no_password_way_into_admin(self):
        self.client.post("/admin/login/", {"username": "boss", "password": TEST_PASSWORD})
        self.client.post(reverse("login"), {"username": "boss", "password": TEST_PASSWORD})
        self.assertNotIn("_auth_user_id", self.client.session)
