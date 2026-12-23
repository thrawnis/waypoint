"""Web Push: encryption (RFC 8291 test vector), VAPID, opt-in, delivery."""
import base64
import json
import struct
from unittest import mock

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.test import SimpleTestCase, override_settings
from django.urls import reverse
from django.utils import timezone

from tracker import push
from tracker.models import (
    Connection, FriendGroup, FriendGroupMembership, Location, LocationReview, PushSubscription,
)
from tracker.tests.helpers import AppTestCase

B = push.b64u_decode
PRIVATE, PUBLIC = push.generate_keypair()
PUSH_ON = override_settings(WEBPUSH_VAPID_PRIVATE_KEY=PRIVATE, WEBPUSH_VAPID_SUBJECT="mailto:ops@example.com",
                            WEBPUSH_SEND_INLINE=True)


def decrypt(body, ua_private, auth_secret):
    """Independent receiver side of RFC 8291 (what the browser does)."""
    salt, rs, idlen = body[:16], struct.unpack("!I", body[16:20])[0], body[20]
    as_public = body[21:21 + idlen]
    ct = body[21 + idlen:]
    ua_public = push._raw_public(ua_private)
    as_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_public)
    secret = ua_private.exchange(ec.ECDH(), as_key)
    ikm = push._hmac(push._hmac(auth_secret, secret), b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = push._hmac(salt, ikm)
    cek = push._hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = push._hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]
    plain = AESGCM(cek).decrypt(nonce, ct, None)
    assert rs == 4096 and plain.endswith(b"\x02")
    return plain[:-1]


def browser_keys():
    ua = ec.generate_private_key(ec.SECP256R1())
    auth = b"0123456789abcdef"
    return ua, push.b64u_encode(push._raw_public(ua)), push.b64u_encode(auth), auth


class EncryptionTests(SimpleTestCase):
    def test_rfc8291_appendix_a_test_vector(self):
        as_private = ec.derive_private_key(
            int.from_bytes(B("yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw"), "big"), ec.SECP256R1())
        body = push.encrypt(
            b"When I grow up, I want to be a watermelon",
            "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
            "BTBZMqHH6r4Tts7J_aSIgg",
            salt=B("DGv6ra1nlYgDCS1FRnbzlw"), as_private=as_private)
        self.assertEqual(push.b64u_encode(body),
                         "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A_yl95bQpu6cVPTpK4Mqgkf1CXztLVBSt2Ks3oZwbuwXPXLWyouBWLVWGNWQexSgSxsj_Qulcy4a-fN")

    def test_round_trip_with_a_fresh_browser_key(self):
        ua, p256dh, auth_b64, auth = browser_keys()
        body = push.encrypt(b'{"hello":"world"}', p256dh, auth_b64)
        self.assertEqual(decrypt(body, ua, auth), b'{"hello":"world"}')

    def test_bad_keys_are_refused(self):
        for p256dh, auth in (("", ""), ("AAAA", "BTBZMqHH6r4Tts7J_aSIgg"), (PUBLIC, "short")):
            with self.assertRaises(ValueError):
                push.encrypt(b"x", p256dh, auth)


@PUSH_ON
class VapidTests(SimpleTestCase):
    def test_jwt_is_valid_es256_for_the_endpoint_origin(self):
        header = push.vapid_header("https://web.push.apple.com/QAbc123?x=1", now=1_000_000)
        jwt = header.split("t=")[1].split(",")[0]
        k = header.split("k=")[1]
        self.assertEqual(k, PUBLIC)
        h, c, sig = jwt.split(".")
        claims = json.loads(B(c))
        self.assertEqual(claims["aud"], "https://web.push.apple.com")
        self.assertEqual(claims["sub"], "mailto:ops@example.com")
        self.assertEqual(claims["exp"], 1_000_000 + 12 * 3600)
        self.assertEqual(json.loads(B(h))["alg"], "ES256")
        raw = B(sig)
        der = encode_dss_signature(int.from_bytes(raw[:32], "big"), int.from_bytes(raw[32:], "big"))
        key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), B(PUBLIC))
        key.verify(der, (h + "." + c).encode(), ec.ECDSA(hashes.SHA256()))   # raises if wrong

    def test_enabled_and_public_key(self):
        self.assertTrue(push.enabled())
        self.assertEqual(push.public_key_b64(), PUBLIC)

    @override_settings(WEBPUSH_VAPID_PRIVATE_KEY="")
    def test_off_without_key(self):
        self.assertFalse(push.enabled())
        self.assertEqual(push.public_key_b64(), "")

    @override_settings(WEBPUSH_VAPID_PRIVATE_KEY="not a key")
    def test_bad_key_means_off(self):
        self.assertFalse(push.enabled())


class EndpointTests(SimpleTestCase):
    def test_only_known_push_services(self):
        ok = ["https://web.push.apple.com/abc", "https://fcm.googleapis.com/fcm/send/abc",
              "https://updates.push.services.mozilla.com/wpush/v2/abc",
              "https://wns2-par02p.notify.windows.com/w/?token=abc"]
        bad = ["http://web.push.apple.com/abc", "https://169.254.169.254/latest", "https://localhost/x",
               "https://evilpush.apple.com.example.org/", "https://web.push.apple.com:8443/x",
               "https://user@web.push.apple.com/x", "javascript:alert(1)", "", "https://notapple.com/push.apple.com"]
        for e in ok:
            self.assertTrue(push.endpoint_allowed(e), e)
        for e in bad:
            self.assertFalse(push.endpoint_allowed(e), e)


class FakeResponse:
    def __init__(self, status):
        self.status_code = status


@PUSH_ON
class SubscribeAndDeliverTests(AppTestCase):
    def setUp(self):
        self.alice = self.make_user("alice")
        self.bob = self.make_user("bob")
        self.ua, self.p256dh, self.auth_b64, self.auth = browser_keys()
        self.endpoint = "https://web.push.apple.com/QDevice1"

    def subscribe(self, user, endpoint=None, **override):
        self.client.force_login(user)
        body = {"endpoint": endpoint or self.endpoint, "keys": {"p256dh": self.p256dh, "auth": self.auth_b64}}
        body.update(override)
        return self.client.post(reverse("push_subscribe"), json.dumps(body), content_type="application/json")

    def test_subscribe(self):
        resp = self.subscribe(self.alice, HTTP_USER_AGENT="x")
        self.assertEqual(resp.status_code, 200, resp.content)
        sub = PushSubscription.objects.get()
        self.assertEqual((sub.user, sub.endpoint), (self.alice, self.endpoint))

    def test_unknown_push_host_is_refused(self):
        resp = self.subscribe(self.alice, endpoint="https://169.254.169.254/latest/meta-data")
        self.assertEqual(resp.status_code, 400)
        self.assertFalse(PushSubscription.objects.exists())

    def test_bad_keys_are_refused(self):
        resp = self.subscribe(self.alice, keys={"p256dh": "nope", "auth": "nope"})
        self.assertEqual(resp.status_code, 400)

    def test_device_moves_to_the_account_now_signed_in(self):
        self.subscribe(self.alice)
        self.subscribe(self.bob)
        self.assertEqual(PushSubscription.objects.get().user, self.bob)

    def test_unsubscribe_only_removes_my_own(self):
        self.subscribe(self.alice)
        self.client.force_login(self.bob)
        self.client.post(reverse("push_unsubscribe"), json.dumps({"endpoint": self.endpoint}),
                         content_type="application/json")
        self.assertTrue(PushSubscription.objects.exists())
        self.client.force_login(self.alice)
        self.client.post(reverse("push_unsubscribe"), json.dumps({"endpoint": self.endpoint}),
                         content_type="application/json")
        self.assertFalse(PushSubscription.objects.exists())

    @override_settings(WEBPUSH_VAPID_PRIVATE_KEY="")
    def test_subscribe_when_off(self):
        self.assertEqual(self.subscribe(self.alice).status_code, 404)

    def test_settings_page_shows_the_opt_in_only_when_on(self):
        self.client.force_login(self.alice)
        html = self.client.get(reverse("two_factor_settings")).content.decode()
        self.assertIn("Turn on for this device", html)
        self.assertIn(PUBLIC, html)
        with override_settings(WEBPUSH_VAPID_PRIVATE_KEY=""):
            html = self.client.get(reverse("two_factor_settings")).content.decode()
        self.assertNotIn("Turn on for this device", html)

    def sent_messages(self, calls):
        out = []
        for call in calls:
            url, body, headers, _timeout = call.args
            self.assertEqual(headers["Content-Encoding"], "aes128gcm")
            self.assertTrue(headers["Authorization"].startswith("vapid t="))
            out.append((url, json.loads(decrypt(body, self.ua, self.auth))))
        return out

    def test_review_on_my_behalf_sends_a_generic_notification(self):
        self.subscribe(self.bob)
        Connection.objects.create(user_low=self.alice, user_high=self.bob)
        place = Location.objects.create(name="Secret Speakeasy")
        self.client.force_login(self.alice)
        with mock.patch.object(push, "_post", return_value=FakeResponse(201)) as post, \
                self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("location_review_on_behalf", args=[place.pk]),
                             {"subject": self.bob.pk, "rating": "4", "notes": "Loved the gin"})
        self.assertTrue(LocationReview.objects.filter(user=self.bob).exists())
        [(url, msg)] = self.sent_messages(post.call_args_list)
        self.assertEqual(url, self.endpoint)
        self.assertEqual(msg["body"], push.MESSAGES["onbehalf"])
        self.assertEqual(msg["url"], reverse("on_behalf_reviews"))
        flat = json.dumps(msg)
        for private in ("Secret Speakeasy", "Loved the gin", "alice", "4"):
            self.assertNotIn(private, flat)
        self.assertIsNotNone(PushSubscription.objects.get().last_success_at)

    def test_join_request_notifies_members_not_the_requester(self):
        group = FriendGroup.objects.create(name="Book club")
        FriendGroupMembership.objects.create(group=group, user=self.alice)
        self.subscribe(self.alice)
        carol = self.make_user("carol")
        self.subscribe(carol, endpoint="https://fcm.googleapis.com/fcm/send/carol")
        self.client.force_login(carol)
        with mock.patch.object(push, "_post", return_value=FakeResponse(201)) as post, \
                self.captureOnCommitCallbacks(execute=True):
            self.client.post(reverse("group_invite_preview", args=[group.invite_token]))
        [(url, msg)] = self.sent_messages(post.call_args_list)
        self.assertEqual(url, self.endpoint)
        self.assertEqual(msg["body"], push.MESSAGES["join_request"])
        self.assertNotIn("Book club", json.dumps(msg))

    def test_gone_subscriptions_are_removed(self):
        self.subscribe(self.alice)
        with mock.patch.object(push, "_post", return_value=FakeResponse(410)):
            self.assertEqual(push.send_to_user(self.alice, {"title": "t", "body": "b"}), 0)
        self.assertFalse(PushSubscription.objects.exists())

    def test_network_error_keeps_the_subscription(self):
        self.subscribe(self.alice)
        with mock.patch.object(push, "_post", side_effect=OSError("down")):
            self.assertEqual(push.send_to_user(self.alice, {"title": "t", "body": "b"}), 0)
        self.assertTrue(PushSubscription.objects.exists())

    def test_send_a_test(self):
        self.subscribe(self.alice)
        with mock.patch.object(push, "_post", return_value=FakeResponse(201)) as post:
            resp = self.client.post(reverse("push_test"))
        self.assertEqual(resp.json()["sent"], 1)
        [(_, msg)] = self.sent_messages(post.call_args_list)
        self.assertEqual(msg["body"], push.MESSAGES["test"])

    @override_settings(WEBPUSH_VAPID_PRIVATE_KEY="")
    def test_nothing_is_sent_when_off(self):
        PushSubscription.objects.create(user=self.alice, endpoint=self.endpoint, p256dh=self.p256dh, auth=self.auth_b64)
        with mock.patch.object(push, "_post") as post, self.captureOnCommitCallbacks(execute=True):
            push.notify([self.alice], "test")
        post.assert_not_called()

    def test_deleting_the_account_removes_devices(self):
        self.subscribe(self.alice)
        self.alice.delete()
        self.assertFalse(PushSubscription.objects.exists())
