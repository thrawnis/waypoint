"""Single sign-on (OpenID Connect / Authelia).

A fake provider stands in for Authelia: discovery, JWKS, token and userinfo
endpoints, with ID tokens signed by a real RSA (or EC) key, so signature and
claim checks run for real.
"""
import base64
import json
import time
from unittest import mock
from urllib.parse import parse_qs, urlparse

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from django.contrib.auth.models import User
from django.core.cache import cache
from django.test import override_settings
from django.urls import reverse

from tracker import oidc
from tracker.models import EmailVerification, OIDCIdentity, TermsAcceptance, TOTPDevice, WebAuthnCredential
from tracker.tests.helpers import TEST_PASSWORD, AppTestCase

ISSUER = "https://auth.example.com"
CLIENT_ID = "waypoint"

OIDC_SETTINGS = dict(
    OIDC_ENABLED=True, OIDC_ISSUER=ISSUER, OIDC_CLIENT_ID=CLIENT_ID, OIDC_CLIENT_SECRET="s3cret",
    OIDC_PROVIDER_NAME="Authelia", OIDC_SCOPES="openid profile email groups", OIDC_REDIRECT_URI="",
    OIDC_TOKEN_AUTH_METHOD="client_secret_basic", OIDC_USERNAME_CLAIM="preferred_username",
    OIDC_GROUPS_CLAIM="groups", OIDC_AUTO_CREATE_USERS=True, OIDC_LINK_BY_EMAIL=False,
    OIDC_ALLOWED_GROUPS=[], OIDC_ADMIN_GROUP="", OIDC_TRUST_PROVIDER_MFA=True,
    OIDC_DISABLE_LOCAL_LOGIN=False, OIDC_LOGOUT_FROM_PROVIDER=False, OIDC_TIMEOUT=5,
)


def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def int_b64(n):
    return b64(n.to_bytes((n.bit_length() + 7) // 8, "big"))


class FakeResponse:
    def __init__(self, body, status=200, content_type="application/json"):
        self._body = body
        self.status_code = status
        self.headers = {"Content-Type": content_type}
        self.text = body if isinstance(body, str) else json.dumps(body)

    def json(self):
        if isinstance(self._body, str):
            raise ValueError("not json")
        return self._body

    def raise_for_status(self):
        if self.status_code >= 400:
            import requests
            raise requests.HTTPError(str(self.status_code))


class FakeProvider:
    """Just enough of Authelia for the tests."""

    def __init__(self, alg="RS256"):
        self.alg = alg
        if alg.startswith("ES"):
            self.key = ec.generate_private_key(ec.SECP256R1())
            nums = self.key.public_key().public_numbers()
            self.jwk = {"kty": "EC", "crv": "P-256", "x": int_b64(nums.x), "y": int_b64(nums.y)}
        else:
            self.key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            nums = self.key.public_key().public_numbers()
            self.jwk = {"kty": "RSA", "n": int_b64(nums.n), "e": int_b64(nums.e)}
        self.jwk.update(kid="k1", use="sig", alg=alg)
        self.claims = {}          # extra/overriding ID token claims
        self.userinfo = {}
        self.token_status = 200
        self.discovery_issuer = ISSUER
        self.last_token_request = None
        self.nonce = None

    def sign(self, claims, key=None, alg=None, kid="k1"):
        alg = alg or self.alg
        header = b64(json.dumps({"alg": alg, "kid": kid, "typ": "JWT"}).encode())
        payload = b64(json.dumps(claims).encode())
        signing_input = "{}.{}".format(header, payload).encode()
        key = key or self.key
        if alg.startswith("ES"):
            r, s = decode_dss_signature(key.sign(signing_input, ec.ECDSA(hashes.SHA256())))
            sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
        elif alg == "none":
            sig = b""
        else:
            sig = key.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
        return "{}.{}.{}".format(header, payload, b64(sig))

    def id_token(self):
        now = int(time.time())
        claims = {"iss": ISSUER, "aud": [CLIENT_ID], "sub": "sub-alice", "exp": now + 300,
                  "iat": now, "nonce": self.nonce, "amr": ["pwd", "otp", "mfa"]}
        claims.update(self.claims)
        return self.sign({k: v for k, v in claims.items() if v is not None})

    def get(self, url, **kwargs):
        if url.endswith("/.well-known/openid-configuration"):
            return FakeResponse({
                "issuer": self.discovery_issuer,
                "authorization_endpoint": ISSUER + "/api/oidc/authorization",
                "token_endpoint": ISSUER + "/api/oidc/token",
                "userinfo_endpoint": ISSUER + "/api/oidc/userinfo",
                "jwks_uri": ISSUER + "/jwks.json",
                "end_session_endpoint": ISSUER + "/logout",
            })
        if url.endswith("/jwks.json"):
            return FakeResponse({"keys": [self.jwk]})
        if url.endswith("/userinfo"):
            info = {"sub": "sub-alice", "preferred_username": "alice", "email": "alice@example.com",
                    "email_verified": True, "groups": ["users"]}
            info.update(self.userinfo)
            return FakeResponse(info)
        raise AssertionError("unexpected GET " + url)

    def post(self, url, **kwargs):
        assert url.endswith("/token"), url
        self.last_token_request = kwargs
        if self.token_status != 200:
            return FakeResponse({"error": "invalid_grant"}, status=self.token_status)
        return FakeResponse({"access_token": "at", "token_type": "Bearer", "id_token": self.id_token()})


@override_settings(**OIDC_SETTINGS)
class OIDCTestCase(AppTestCase):
    def setUp(self):
        cache.clear()
        self.provider = FakeProvider()
        p1 = mock.patch.object(oidc, "_http_get", side_effect=lambda url, **kw: self.provider.get(url, **kw))
        p2 = mock.patch.object(oidc, "_http_post", side_effect=lambda url, **kw: self.provider.post(url, **kw))
        p1.start()
        p2.start()
        self.addCleanup(p1.stop)
        self.addCleanup(p2.stop)

    def start(self, url_name="oidc_login", method="get", **params):
        resp = getattr(self.client, method)(reverse(url_name), params)
        self.assertEqual(resp.status_code, 302)
        auth = urlparse(resp["Location"])
        q = {k: v[0] for k, v in parse_qs(auth.query).items()}
        self.provider.nonce = q.get("nonce")
        return q

    def sign_in(self, code="the-code", tamper_state=False, create=True, **start_params):
        """Sign in with the provider. If the login is unknown, `create` presses
        "Create a new account" on the page that asks."""
        q = self.start(**start_params)
        state = "wrong" if tamper_state else q["state"]
        resp = self.client.get(reverse("oidc_callback"), {"code": code, "state": state})
        if create and resp["Location"] == reverse("oidc_welcome"):
            resp = self.client.post(reverse("oidc_welcome"), {"action": "create"})
        return resp

    def signed_in_as(self):
        uid = self.client.session.get("_auth_user_id")
        return User.objects.get(pk=uid).username if uid else None


class FlowTests(OIDCTestCase):
    def test_authorization_request_uses_pkce_state_and_nonce(self):
        q = self.start()
        self.assertEqual(q["response_type"], "code")
        self.assertEqual(q["client_id"], CLIENT_ID)
        self.assertEqual(q["code_challenge_method"], "S256")
        self.assertEqual(q["redirect_uri"], "http://testserver/accounts/oidc/callback/")
        self.assertIn("openid", q["scope"].split())
        for field in ("state", "nonce", "code_challenge"):
            self.assertGreaterEqual(len(q[field]), 32)

    def test_token_request_sends_the_pkce_verifier_and_basic_auth(self):
        self.sign_in()
        req = self.provider.last_token_request
        self.assertEqual(req["auth"], (CLIENT_ID, "s3cret"))
        self.assertEqual(req["data"]["grant_type"], "authorization_code")
        self.assertEqual(req["data"]["code"], "the-code")
        self.assertTrue(req["data"]["code_verifier"])
        self.assertNotIn("client_secret", req["data"])

    @override_settings(HTTPS_ENABLED=True)
    def test_redirect_uri_is_https_behind_a_tls_proxy(self):
        self.assertTrue(self.start()["redirect_uri"].startswith("https://"))

    def test_new_user_is_created_and_signed_in(self):
        resp = self.sign_in()
        self.assertRedirects(resp, reverse("location_list"), fetch_redirect_response=False)
        user = User.objects.get(username="alice")
        self.assertEqual(user.email, "alice@example.com")
        self.assertFalse(user.has_usable_password())
        self.assertTrue(EmailVerification.objects.get(user=user).verified)
        self.assertTrue(OIDCIdentity.objects.filter(user=user, issuer=ISSUER, subject="sub-alice").exists())
        self.assertEqual(self.signed_in_as(), "alice")

    def test_returning_user_matched_by_subject_even_if_username_changed(self):
        self.sign_in()
        self.client.logout()
        self.provider.userinfo = {"preferred_username": "alice-renamed", "email": "new@example.com"}
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "alice")
        self.assertEqual(User.objects.count(), 1)

    def test_next_is_honoured_but_only_on_this_site(self):
        resp = self.sign_in(next="/collections/")
        self.assertEqual(resp["Location"], "/collections/")
        self.client.logout()
        resp = self.sign_in(next="https://evil.example/")
        self.assertEqual(resp["Location"], reverse("location_list"))

    def test_new_account_still_has_to_accept_terms(self):
        self.sign_in()
        resp = self.client.get(reverse("location_list"))
        self.assertEqual(resp.status_code, 302)
        self.assertIn(reverse("terms"), resp["Location"])

    def test_first_ever_account_becomes_admin_like_registration(self):
        self.sign_in()
        self.assertTrue(User.objects.get(username="alice").is_superuser)

    def test_cancelled_at_the_provider(self):
        q = self.start()
        resp = self.client.get(reverse("oidc_callback"), {"error": "access_denied", "state": q["state"]})
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())

    def test_disabled_when_not_configured(self):
        with self.settings(OIDC_ENABLED=False):
            self.assertEqual(self.client.get(reverse("oidc_login")).status_code, 404)
            self.assertEqual(self.client.get(reverse("oidc_callback")).status_code, 404)
            self.assertNotContains(self.client.get(reverse("login")), 'id="sso-login-btn"')

    def test_login_page_shows_the_button(self):
        self.assertContains(self.client.get(reverse("login")), 'id="sso-login-btn"')

    def test_unreachable_provider_gives_a_friendly_error(self):
        import requests
        with mock.patch.object(oidc, "_http_get", side_effect=requests.ConnectionError("down")):
            resp = self.client.get(reverse("oidc_login"), follow=True)
        self.assertContains(resp, "reach Authelia right now")


class TokenValidationTests(OIDCTestCase):
    """Every one of these must refuse the sign-in and create no account."""

    def assertRefused(self, resp):
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())
        self.assertFalse(User.objects.exists())

    def test_state_mismatch(self):
        self.assertRefused(self.sign_in(tamper_state=True))

    def test_state_cannot_be_replayed(self):
        q = self.start()
        self.client.get(reverse("oidc_callback"), {"code": "c", "state": q["state"]})
        self.client.logout()
        User.objects.all().delete()
        self.assertRefused(self.client.get(reverse("oidc_callback"), {"code": "c", "state": q["state"]}))

    def test_wrong_nonce(self):
        self.provider.claims = {"nonce": "attacker-nonce"}
        self.assertRefused(self.sign_in())

    def test_wrong_audience(self):
        self.provider.claims = {"aud": ["some-other-app"]}
        self.assertRefused(self.sign_in())

    def test_wrong_issuer(self):
        self.provider.claims = {"iss": "https://evil.example.com"}
        self.assertRefused(self.sign_in())

    def test_expired(self):
        self.provider.claims = {"exp": int(time.time()) - 3600}
        self.assertRefused(self.sign_in())

    def test_signed_by_another_key(self):
        other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        real_sign = self.provider.sign
        self.provider.sign = lambda claims, **kw: real_sign(claims, key=other)
        self.assertRefused(self.sign_in())

    def test_unsigned_token(self):
        real_sign = self.provider.sign
        self.provider.sign = lambda claims, **kw: real_sign(claims, alg="none")
        self.assertRefused(self.sign_in())

    def test_discovery_with_a_different_issuer(self):
        self.provider.discovery_issuer = "https://evil.example.com"
        resp = self.client.get(reverse("oidc_login"))
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)

    def test_token_endpoint_error(self):
        self.provider.token_status = 400
        self.assertRefused(self.sign_in())

    def test_userinfo_for_a_different_subject(self):
        self.provider.userinfo = {"sub": "someone-else"}
        self.assertRefused(self.sign_in())

    def test_ec_signed_tokens_work(self):
        self.provider = FakeProvider(alg="ES256")
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "alice")


class AccountMatchingTests(OIDCTestCase):
    def test_existing_email_is_not_taken_over(self):
        self.make_user("alice2", )
        User.objects.filter(username="alice2").update(email="alice@example.com")
        resp = self.sign_in()
        self.assertRedirects(resp, reverse("oidc_welcome"), fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())
        self.assertFalse(OIDCIdentity.objects.exists())

    @override_settings(OIDC_LINK_BY_EMAIL=True)
    def test_link_by_verified_email_when_allowed(self):
        existing = self.make_user("alice2")
        User.objects.filter(pk=existing.pk).update(email="alice@example.com")
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "alice2")

    @override_settings(OIDC_LINK_BY_EMAIL=True)
    def test_link_by_email_needs_a_verified_email(self):
        existing = self.make_user("alice2")
        User.objects.filter(pk=existing.pk).update(email="alice@example.com")
        self.provider.userinfo = {"email_verified": False}
        self.sign_in()
        self.assertIsNone(self.signed_in_as())

    def test_existing_username_is_not_taken_over(self):
        self.make_user("Alice")   # different email, same name
        self.sign_in()
        self.assertIsNone(self.signed_in_as())
        self.assertEqual(User.objects.count(), 1)

    @override_settings(OIDC_AUTO_CREATE_USERS=False)
    def test_no_auto_create(self):
        self.sign_in()
        self.assertIsNone(self.signed_in_as())
        self.assertFalse(User.objects.exists())

    def test_inactive_user_is_refused(self):
        self.sign_in()
        self.client.logout()
        User.objects.filter(username="alice").update(is_active=False)
        self.sign_in()
        self.assertIsNone(self.signed_in_as())

    @override_settings(OIDC_ALLOWED_GROUPS=["waypoint"])
    def test_allowed_groups(self):
        self.sign_in()
        self.assertIsNone(self.signed_in_as())
        self.provider.userinfo = {"groups": ["users", "waypoint"]}
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "alice")

    @override_settings(OIDC_ADMIN_GROUP="admins")
    def test_admin_group_grants_and_removes_staff(self):
        self.make_user("someone-else")   # so alice isn't the first account
        self.provider.userinfo = {"groups": ["admins"]}
        self.sign_in()
        self.assertTrue(User.objects.get(username="alice").is_staff)
        self.client.logout()
        self.provider.userinfo = {"groups": []}
        self.sign_in()
        self.assertFalse(User.objects.get(username="alice").is_staff)


class UnknownLoginTests(OIDCTestCase):
    """A provider login with no Waypoint account: ask, never decide."""

    LINK_LOGIN = "/accounts/login/?next=/accounts/oidc/link/"

    def local_login(self, user):
        return self.client.post(reverse("login"), {
            "username": user.username, "password": TEST_PASSWORD, "next": reverse("oidc_link")})

    def test_nothing_is_created_until_asked(self):
        resp = self.sign_in(create=False)
        self.assertRedirects(resp, reverse("oidc_welcome"), fetch_redirect_response=False)
        page = self.client.get(reverse("oidc_welcome"))
        self.assertContains(page, 'id="sso-create"')
        self.assertContains(page, self.LINK_LOGIN)
        self.assertFalse(User.objects.exists())
        self.assertFalse(OIDCIdentity.objects.exists())
        self.assertIsNone(self.signed_in_as())

    def test_link_after_local_login_needs_a_yes(self):
        bob = self.make_user("bob")
        self.sign_in(create=False, next="/visits/")
        page = self.client.get(self.LINK_LOGIN)
        self.assertContains(page, "existing Waypoint account")
        self.assertNotContains(page, 'id="sso-login-btn"')
        self.assertRedirects(self.local_login(bob), reverse("oidc_link"), fetch_redirect_response=False)
        self.assertContains(self.client.get(reverse("oidc_link")), "Link accounts?")
        self.assertFalse(OIDCIdentity.objects.exists())
        resp = self.client.post(reverse("oidc_link"), {"action": "link"})
        self.assertEqual(resp["Location"], "/visits/")
        self.assertEqual(OIDCIdentity.objects.get(subject="sub-alice").user, bob)
        self.client.logout()
        self.sign_in(create=False)
        self.assertEqual(self.signed_in_as(), "bob")

    def test_declining_leaves_the_account_alone(self):
        bob = self.make_user("bob")
        self.sign_in(create=False)
        self.local_login(bob)
        self.client.post(reverse("oidc_link"), {"action": "skip"})
        self.assertFalse(OIDCIdentity.objects.exists())
        self.assertEqual(self.signed_in_as(), "bob")
        self.client.post(reverse("oidc_link"), {"action": "link"})   # the offer is gone
        self.assertFalse(OIDCIdentity.objects.exists())

    def test_link_goes_through_waypoint_2fa(self):
        bob = self.make_user("bob")
        TOTPDevice.objects.create(user=bob, secret="JBSWY3DPEHPK3PXP", confirmed=True)
        self.sign_in(create=False)
        self.assertRedirects(self.local_login(bob), reverse("two_factor_verify"), fetch_redirect_response=False)
        self.client.post(reverse("oidc_link"), {"action": "link"})
        self.assertFalse(OIDCIdentity.objects.exists())
        self.assertEqual(self.client.session["pre_2fa_next"], reverse("oidc_link"))

    def test_account_linked_to_another_login_is_not_relinked(self):
        bob = self.make_user("bob")
        OIDCIdentity.objects.create(user=bob, issuer=ISSUER, subject="sub-other")
        self.sign_in(create=False)
        self.local_login(bob)
        self.client.post(reverse("oidc_link"), {"action": "link"})
        self.assertEqual(OIDCIdentity.objects.get().subject, "sub-other")

    def test_taken_username_only_offers_linking(self):
        self.make_user("Alice")
        User.objects.update(email="someone@example.com")   # only the name matches
        self.sign_in(create=False)
        page = self.client.get(reverse("oidc_welcome"))
        self.assertContains(page, "already taken")
        self.assertContains(page, self.LINK_LOGIN)
        self.assertNotContains(page, 'id="sso-create"')

    @override_settings(OIDC_AUTO_CREATE_USERS=False)
    def test_only_linking_when_creation_is_off(self):
        self.sign_in(create=False)
        page = self.client.get(reverse("oidc_welcome"))
        self.assertContains(page, self.LINK_LOGIN)
        self.assertNotContains(page, 'id="sso-create"')
        self.client.post(reverse("oidc_welcome"), {"action": "create"})
        self.assertFalse(User.objects.exists())

    def test_cancel_and_expiry_forget_the_login(self):
        self.sign_in(create=False)
        self.client.post(reverse("oidc_welcome"), {"action": "cancel"})
        self.client.post(reverse("oidc_welcome"), {"action": "create"})
        self.assertFalse(User.objects.exists())
        self.sign_in(create=False)
        with mock.patch.object(oidc, "_PENDING_TTL", -1):
            resp = self.client.post(reverse("oidc_welcome"), {"action": "create"})
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)
        self.assertFalse(User.objects.exists())

    def test_welcome_without_a_provider_login(self):
        resp = self.client.post(reverse("oidc_welcome"), {"action": "create"})
        self.assertRedirects(resp, reverse("login"), fetch_redirect_response=False)
        self.assertFalse(User.objects.exists())

    @override_settings(OIDC_DISABLE_LOCAL_LOGIN=True)
    def test_sso_only_still_asks_before_creating(self):
        self.sign_in(create=False)
        page = self.client.get(reverse("oidc_welcome"))
        self.assertContains(page, 'id="sso-create"')
        self.assertNotContains(page, 'id="sso-link-existing"')
        self.assertFalse(User.objects.exists())

    @override_settings(OIDC_DISABLE_LOCAL_LOGIN=True, OIDC_AUTO_CREATE_USERS=False)
    def test_refused_when_there_is_nothing_to_choose(self):
        self.assertRedirects(self.sign_in(create=False), reverse("login"), fetch_redirect_response=False)


class TwoFactorTests(OIDCTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.make_user("bob")
        OIDCIdentity.objects.create(user=self.user, issuer=ISSUER, subject="sub-alice")
        TOTPDevice.objects.create(user=self.user, secret="JBSWY3DPEHPK3PXP", confirmed=True)

    def test_provider_mfa_skips_waypoint_2fa(self):
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "bob")

    def test_single_factor_at_provider_still_needs_waypoint_2fa(self):
        self.provider.claims = {"amr": ["pwd"]}
        resp = self.sign_in()
        self.assertRedirects(resp, reverse("two_factor_verify"), fetch_redirect_response=False)
        self.assertIsNone(self.signed_in_as())
        self.assertEqual(self.client.session["pre_2fa_user"], self.user.pk)

    @override_settings(OIDC_TRUST_PROVIDER_MFA=False)
    def test_provider_mfa_can_be_ignored(self):
        resp = self.sign_in()
        self.assertRedirects(resp, reverse("two_factor_verify"), fetch_redirect_response=False)

    def test_admin_without_waypoint_2fa_passes_gate_after_provider_mfa(self):
        TOTPDevice.objects.all().delete()
        User.objects.filter(pk=self.user.pk).update(is_staff=True)
        self.sign_in()
        resp = self.client.get(reverse("help_page"))
        self.assertEqual(resp.status_code, 200)

    def test_admin_without_any_mfa_is_sent_to_setup(self):
        TOTPDevice.objects.all().delete()
        User.objects.filter(pk=self.user.pk).update(is_staff=True)
        self.provider.claims = {"amr": ["pwd"]}
        self.sign_in()
        resp = self.client.get(reverse("help_page"))
        self.assertRedirects(resp, reverse("two_factor_setup"), fetch_redirect_response=False)

    def test_amr_rules(self):
        self.assertTrue(oidc.provider_did_mfa({"amr": ["mfa"]}))
        self.assertTrue(oidc.provider_did_mfa({"amr": ["pwd", "hwk"]}))
        self.assertFalse(oidc.provider_did_mfa({"amr": ["pwd"]}))
        self.assertFalse(oidc.provider_did_mfa({}))


class ConnectTests(OIDCTestCase):
    def setUp(self):
        super().setUp()
        self.user = self.make_user("carol")
        self.login(self.user)

    def test_connect_then_sign_in_with_provider(self):
        q = self.start("oidc_connect", method="post")
        self.assertEqual(q["prompt"], "login")
        resp = self.client.get(reverse("oidc_callback"), {"code": "c", "state": q["state"]})
        self.assertRedirects(resp, reverse("two_factor_settings"), fetch_redirect_response=False)
        self.assertTrue(OIDCIdentity.objects.filter(user=self.user, subject="sub-alice").exists())
        self.client.logout()
        self.sign_in()
        self.assertEqual(self.signed_in_as(), "carol")

    def test_cannot_connect_a_login_used_by_another_account(self):
        other = self.make_user("dave")
        OIDCIdentity.objects.create(user=other, issuer=ISSUER, subject="sub-alice")
        q = self.start("oidc_connect", method="post")
        self.client.get(reverse("oidc_callback"), {"code": "c", "state": q["state"]})
        self.assertFalse(OIDCIdentity.objects.filter(user=self.user).exists())

    def test_connect_requires_post(self):
        self.assertEqual(self.client.get(reverse("oidc_connect")).status_code, 405)

    def test_settings_page_shows_connect_and_disconnect(self):
        self.assertContains(self.client.get(reverse("two_factor_settings")), "Connect Authelia")
        OIDCIdentity.objects.create(user=self.user, issuer=ISSUER, subject="s", username="carol")
        self.assertContains(self.client.get(reverse("two_factor_settings")), "Disconnect")

    def test_disconnect(self):
        OIDCIdentity.objects.create(user=self.user, issuer=ISSUER, subject="s")
        self.client.post(reverse("oidc_disconnect"))
        self.assertFalse(OIDCIdentity.objects.filter(user=self.user).exists())

    def test_cannot_disconnect_the_only_way_in(self):
        self.user.set_unusable_password()
        self.user.save()
        self.client.force_login(self.user)
        OIDCIdentity.objects.create(user=self.user, issuer=ISSUER, subject="s")
        self.client.post(reverse("oidc_disconnect"))
        self.assertTrue(OIDCIdentity.objects.filter(user=self.user).exists())

    def test_can_disconnect_with_a_passkey(self):
        self.user.set_unusable_password()
        self.user.save()
        self.client.force_login(self.user)
        WebAuthnCredential.objects.create(user=self.user, credential_id=b"c", public_key=b"k")
        OIDCIdentity.objects.create(user=self.user, issuer=ISSUER, subject="s")
        self.client.post(reverse("oidc_disconnect"))
        self.assertFalse(OIDCIdentity.objects.filter(user=self.user).exists())


class LocalLoginAndLogoutTests(OIDCTestCase):
    @override_settings(OIDC_DISABLE_LOCAL_LOGIN=True)
    def test_sso_only_mode(self):
        self.make_user("erin")
        page = self.client.get(reverse("login"))
        self.assertContains(page, 'id="sso-login-btn"')
        self.assertNotContains(page, 'name="password"')
        self.assertNotContains(page, 'href="/accounts/register/"')
        self.client.post(reverse("login"), {"username": "erin", "password": "correct horse battery staple 1"})
        self.assertIsNone(self.signed_in_as())
        self.assertRedirects(self.client.get(reverse("register")), reverse("login"), fetch_redirect_response=False)
        self.assertEqual(self.client.post(reverse("passkey_login_options")).status_code, 403)

    def test_password_login_still_works_by_default(self):
        self.make_user("erin")
        self.client.post(reverse("login"), {"username": "erin", "password": "correct horse battery staple 1"})
        self.assertEqual(self.signed_in_as(), "erin")

    def test_logout_stays_local_by_default(self):
        self.sign_in()
        resp = self.client.post(reverse("logout"))
        self.assertFalse(resp["Location"].startswith(ISSUER))
        self.assertIsNone(self.signed_in_as())

    @override_settings(OIDC_LOGOUT_FROM_PROVIDER=True)
    def test_logout_from_provider(self):
        self.sign_in()
        resp = self.client.post(reverse("logout"))
        self.assertTrue(resp["Location"].startswith(ISSUER + "/logout?"))
        q = parse_qs(urlparse(resp["Location"]).query)
        self.assertIn("id_token_hint", q)
        self.assertEqual(q["post_logout_redirect_uri"], ["http://testserver/accounts/login/"])
        self.assertIsNone(self.signed_in_as())
