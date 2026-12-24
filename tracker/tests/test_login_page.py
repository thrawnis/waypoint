"""The login page: one button per available method, password form on demand."""
import re

from django.test import override_settings
from django.urls import reverse

from tracker.tests.helpers import TEST_PASSWORD, AppTestCase

SSO = dict(OIDC_ENABLED=True, OIDC_ISSUER="https://a.example", OIDC_CLIENT_ID="c",
           OIDC_CLIENT_SECRET="s", OIDC_PROVIDER_NAME="Authelia")


class LoginPageTests(AppTestCase):
    def page(self, query=""):
        return self.client.get(reverse("login") + query)

    def form_is_open(self, resp):
        tag = re.search(r'<div id="password-login"[^>]*>', resp.content.decode()).group(0)
        return "hidden" not in tag

    @override_settings(OIDC_DISABLE_LOCAL_LOGIN=False, **SSO)
    def test_three_buttons_with_sso(self):
        resp = self.page()
        for label in ('id="sso-login-btn"', 'id="passkey-login-btn"', 'id="password-login-btn"'):
            self.assertContains(resp, label)
        self.assertFalse(self.form_is_open(resp))

    @override_settings(OIDC_ENABLED=False, OIDC_DISABLE_LOCAL_LOGIN=False)
    def test_no_sso_button_without_sso(self):
        resp = self.page()
        self.assertNotContains(resp, 'id="sso-login-btn"')
        self.assertContains(resp, 'id="passkey-login-btn"')
        self.assertContains(resp, 'id="password-login-btn"')

    @override_settings(OIDC_DISABLE_LOCAL_LOGIN=True, **SSO)
    def test_sso_only(self):
        resp = self.page()
        self.assertContains(resp, 'id="sso-login-btn"')
        self.assertNotContains(resp, 'id="passkey-login-btn"')
        self.assertNotContains(resp, 'id="password-login-btn"')
        self.assertNotContains(resp, 'name="password"')

    def test_password_form_opens_without_javascript(self):
        self.assertTrue(self.form_is_open(self.page("?method=password")))

    def test_failed_login_keeps_the_form_open_with_the_error(self):
        self.make_user("alice")
        resp = self.client.post(reverse("login"), {"username": "alice", "password": "wrong"})
        self.assertTrue(self.form_is_open(resp))
        self.assertContains(resp, "Please enter a correct username and password")

    def test_password_login_keeps_next(self):
        self.make_user("alice")
        self.assertContains(self.page("?next=/visits/"), "?method=password&amp;next=/visits/")
        resp = self.client.post(reverse("login") + "?method=password",
                                {"username": "alice", "password": TEST_PASSWORD, "next": "/visits/"})
        self.assertRedirects(resp, "/visits/", fetch_redirect_response=False)
