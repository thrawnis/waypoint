"""Web Push notifications (RFC 8030), with VAPID (RFC 8292) and payload
encryption (RFC 8291, aes128gcm), using only `cryptography` + `requests`.

Privacy rules:
- Notification text is generic ("A linked account added a review for you").
  No names, places, ratings or review text reach Apple's, Google's or
  Mozilla's push service, or the lock screen.
- Payloads are end-to-end encrypted to the subscribing browser anyway.
- Endpoints come from the browser, so they're only accepted for known push
  services (WEBPUSH_ALLOWED_HOST_SUFFIXES): no requests to arbitrary hosts.

Turn on by setting WEBPUSH_VAPID_PRIVATE_KEY (see docs/push-notifications.md,
`manage.py generate_vapid_keys`).
"""
import base64
import json
import logging
import os
import struct
import threading
import time
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes, hmac, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from django.conf import settings
from django.db import transaction
from django.utils import timezone

logger = logging.getLogger(__name__)

RECORD_SIZE = 4096
TTL_SECONDS = 24 * 3600


# ── base64url ─────────────────────────────────────────────────────────────────

def b64u_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    text = (text or "").strip()
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


# ── VAPID keys ────────────────────────────────────────────────────────────────

def _private_key():
    raw = (getattr(settings, "WEBPUSH_VAPID_PRIVATE_KEY", "") or "").strip()
    if not raw:
        return None
    if raw.startswith("-----BEGIN"):
        return serialization.load_pem_private_key(raw.replace("\\n", "\n").encode(), password=None)
    secret = b64u_decode(raw)
    if len(secret) != 32:
        raise ValueError("a raw VAPID private key is 32 bytes")
    return ec.derive_private_key(int.from_bytes(secret, "big"), ec.SECP256R1())


def enabled():
    try:
        return _private_key() is not None
    except (ValueError, TypeError, base64.binascii.Error):
        logger.error("WEBPUSH_VAPID_PRIVATE_KEY is set but isn't a valid P-256 key; push is off.")
        return False


def _raw_public(key) -> bytes:
    return key.public_key().public_bytes(serialization.Encoding.X962,
                                         serialization.PublicFormat.UncompressedPoint)


def public_key_b64():
    """The applicationServerKey the browser subscribes with."""
    key = _private_key() if enabled() else None
    return b64u_encode(_raw_public(key)) if key else ""


def generate_keypair():
    key = ec.generate_private_key(ec.SECP256R1())
    private = b64u_encode(key.private_numbers().private_value.to_bytes(32, "big"))
    return private, b64u_encode(_raw_public(key))


def vapid_header(endpoint, key=None, now=None):
    """`Authorization: vapid t=<JWT>, k=<public key>` for this endpoint's origin."""
    key = key or _private_key()
    parts = urlsplit(endpoint)
    claims = {
        "aud": "{}://{}".format(parts.scheme, parts.netloc),
        "exp": int(now or time.time()) + 12 * 3600,
        "sub": getattr(settings, "WEBPUSH_VAPID_SUBJECT", "") or "mailto:admin@localhost",
    }
    signing_input = (b64u_encode(json.dumps({"typ": "JWT", "alg": "ES256"}, separators=(",", ":")).encode())
                     + "." + b64u_encode(json.dumps(claims, separators=(",", ":")).encode()))
    der = key.sign(signing_input.encode("ascii"), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    jwt = signing_input + "." + b64u_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))
    return "vapid t={}, k={}".format(jwt, b64u_encode(_raw_public(key)))


# ── RFC 8291 payload encryption ───────────────────────────────────────────────

def _hmac(key, data):
    h = hmac.HMAC(key, hashes.SHA256())
    h.update(data)
    return h.finalize()


def encrypt(plaintext: bytes, ua_public_b64: str, auth_secret_b64: str, salt=None, as_private=None) -> bytes:
    """Encrypt `plaintext` for one subscription (aes128gcm, single record).
    `salt`/`as_private` are only passed by tests (RFC 8291 test vector)."""
    ua_public = b64u_decode(ua_public_b64)
    auth_secret = b64u_decode(auth_secret_b64)
    if len(ua_public) != 65 or ua_public[0] != 4 or len(auth_secret) != 16:
        raise ValueError("bad subscription keys")
    ua_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_public)
    as_private = as_private or ec.generate_private_key(ec.SECP256R1())
    as_public = _raw_public(as_private)
    salt = salt or os.urandom(16)

    ecdh_secret = as_private.exchange(ec.ECDH(), ua_key)
    prk_key = _hmac(auth_secret, ecdh_secret)
    ikm = _hmac(prk_key, b"WebPush: info\x00" + ua_public + as_public + b"\x01")
    prk = _hmac(salt, ikm)
    cek = _hmac(prk, b"Content-Encoding: aes128gcm\x00\x01")[:16]
    nonce = _hmac(prk, b"Content-Encoding: nonce\x00\x01")[:12]

    if len(plaintext) + 1 + 16 > RECORD_SIZE:
        raise ValueError("payload too large")
    ciphertext = AESGCM(cek).encrypt(nonce, plaintext + b"\x02", None)
    header = salt + struct.pack("!IB", RECORD_SIZE, len(as_public)) + as_public
    return header + ciphertext


# ── Sending ───────────────────────────────────────────────────────────────────

DEFAULT_ALLOWED_SUFFIXES = (
    "push.apple.com",               # Safari / iOS home-screen apps
    "fcm.googleapis.com",           # Chrome, Edge (Android), Brave…
    "push.services.mozilla.com",    # Firefox
    "notify.windows.com",           # Edge on Windows
)


def endpoint_allowed(endpoint):
    try:
        parts = urlsplit(endpoint or "")
    except ValueError:
        return False
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or not host or parts.port not in (None, 443) or parts.username:
        return False
    suffixes = getattr(settings, "WEBPUSH_ALLOWED_HOST_SUFFIXES", None) or DEFAULT_ALLOWED_SUFFIXES
    return any(host == s or host.endswith("." + s) for s in suffixes)


def _post(url, data, headers, timeout):
    """The one network call (patched in tests)."""
    import requests
    return requests.post(url, data=data, headers=headers, timeout=timeout, allow_redirects=False)


def send_to_subscription(sub, message, urgency="normal"):
    """Send now. Returns True on success; deletes subscriptions the push
    service says are gone."""
    if not endpoint_allowed(sub.endpoint):
        sub.delete()
        return False
    body = encrypt(json.dumps(message, separators=(",", ":")).encode(), sub.p256dh, sub.auth)
    headers = {
        "Authorization": vapid_header(sub.endpoint),
        "Content-Encoding": "aes128gcm",
        "Content-Type": "application/octet-stream",
        "TTL": str(TTL_SECONDS),
        "Urgency": urgency,
    }
    try:
        resp = _post(sub.endpoint, body, headers, getattr(settings, "WEBPUSH_TIMEOUT", 10))
    except Exception as exc:  # network trouble: keep the subscription, try next time
        logger.warning("push to %s failed: %s", urlsplit(sub.endpoint).hostname, exc)
        return False
    if resp.status_code in (404, 410):
        sub.delete()               # unsubscribed or expired
        return False
    if resp.status_code >= 300:
        logger.warning("push service %s answered %s", urlsplit(sub.endpoint).hostname, resp.status_code)
        return False
    type(sub).objects.filter(pk=sub.pk).update(last_success_at=timezone.now())
    return True


def send_to_user(user, message, urgency="normal"):
    from .models import PushSubscription
    sent = 0
    for sub in PushSubscription.objects.filter(user=user):
        try:
            sent += bool(send_to_subscription(sub, message, urgency))
        except ValueError:
            sub.delete()           # unusable keys
    return sent


def _run(fn):
    if getattr(settings, "WEBPUSH_SEND_INLINE", False):
        fn()
    else:
        threading.Thread(target=fn, daemon=True).start()


def notify(users, kind, url="/"):
    """Queue a generic notification to `users` (once the current database
    transaction commits; off the request thread)."""
    if not enabled():
        return
    text = MESSAGES[kind]
    message = {"title": "Waypoint", "body": text, "url": url, "tag": kind}
    user_ids = [u.pk for u in users if u is not None]
    if not user_ids:
        return

    def deliver():
        from django.contrib.auth.models import User
        from django.db import connection
        try:
            for user in User.objects.filter(pk__in=user_ids, is_active=True):
                send_to_user(user, message)
        except Exception:
            logger.exception("push delivery failed")
        finally:
            if not getattr(settings, "WEBPUSH_SEND_INLINE", False):
                connection.close()

    transaction.on_commit(lambda: _run(deliver))


# Generic on purpose: this text shows on lock screens and passes through the
# push service (encrypted). Never put names, places or review text here.
MESSAGES = {
    "onbehalf": "A linked account added a review for you. Tap to look it over.",
    "join_request": "Someone asked to join one of your groups.",
    "test": "Notifications are working on this device.",
}
