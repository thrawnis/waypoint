"""Single sign-on with an OpenID Connect provider (built and tested for
Authelia; any standard OIDC provider should work).

Flow: Authorization Code with PKCE (S256), a per-attempt `state` (CSRF) and
`nonce` (replay), a confidential client authenticating to the token endpoint.
The ID token's signature is checked against the provider's published keys
(JWKS) and its issuer, audience, expiry and nonce are validated; extra claims
(email, groups) come from the userinfo endpoint, because Authelia keeps them
out of the ID token by default.

Account rules (see docs/authelia-sso.md):
  - A provider login is tied to one Waypoint account by its (issuer, subject)
    pair — never by a username or email that could change or be reused.
  - A provider login Waypoint doesn't know never creates or links an account by
    itself. The person is asked (oidc_welcome): log in to an existing account
    and confirm linking it (oidc_link), or create a new one (only offered when
    OIDC_AUTO_CREATE_USERS is on (off by default) and the email/username are free). The checked
    claims wait in the session meanwhile. The one exception is
    OIDC_LINK_BY_EMAIL (off by default), which links by verified email.
  - The usual gates still apply afterwards: Terms, email verification, admin
    2FA. Waypoint's own 2FA step is skipped only when the provider reports it
    already did multi-factor authentication (OIDC_TRUST_PROVIDER_MFA).

All configuration is in settings (OIDC_*), read from the environment.
"""
import base64
import hashlib
import json
import logging
import re
import secrets
import time

import requests
from django.conf import settings
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.http import Http404
from django.shortcuts import redirect, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.cache import never_cache
from django.views.decorators.http import require_POST

from .models import EmailVerification, OIDCIdentity, WebAuthnCredential
from .permissions import user_has_mfa
from .ratelimit import check_rate

logger = logging.getLogger(__name__)

_DISCOVERY_TTL = 3600
_FLOW_TTL = 600            # an unfinished sign-in attempt expires after 10 minutes
_PENDING_TTL = 900         # time to choose between linking and creating an account
_MAX_PENDING_FLOWS = 5     # several tabs may start a sign-in at once
_CLOCK_LEEWAY = 60
_SESSION_FLOWS = "oidc_flows"
_SESSION_ID_TOKEN = "oidc_id_token"
_SESSION_PENDING = "oidc_pending"   # a checked provider login with no Waypoint account yet
_BACKEND = "tracker.auth_backends.CaseInsensitiveModelBackend"
_MFA_FACTORS = {"otp", "hwk", "swk", "sc", "pop", "fpt", "face", "iris", "retina", "vbm"}


class OIDCError(Exception):
    """Something went wrong talking to the provider or checking its answer.
    The message is for the log; people see a generic one."""


# ── Configuration ─────────────────────────────────────────────────────────

def enabled():
    return bool(getattr(settings, "OIDC_ENABLED", False))


def provider_name():
    return getattr(settings, "OIDC_PROVIDER_NAME", "") or "single sign-on"


def _issuer():
    return settings.OIDC_ISSUER.rstrip("/")


def _redirect_uri(request):
    if settings.OIDC_REDIRECT_URI:
        return settings.OIDC_REDIRECT_URI
    # Same reasoning as tracker.views.auth._webauthn_origin: behind a TLS proxy,
    # HTTPS_ENABLED is more reliable than the per-request forwarded header.
    scheme = "https" if (settings.HTTPS_ENABLED or request.is_secure()) else "http"
    return "{}://{}{}".format(scheme, request.get_host(), reverse("oidc_callback"))


def _http_get(url, **kwargs):
    return requests.get(url, timeout=settings.OIDC_TIMEOUT, **kwargs)


def _http_post(url, **kwargs):
    return requests.post(url, timeout=settings.OIDC_TIMEOUT, **kwargs)


def discovery():
    """The provider's metadata, cached. Its issuer must match OIDC_ISSUER."""
    key = "oidc:discovery:" + _issuer()
    doc = cache.get(key)
    if doc:
        return doc
    try:
        resp = _http_get(_issuer() + "/.well-known/openid-configuration")
        resp.raise_for_status()
        doc = resp.json()
    except (requests.RequestException, ValueError) as e:
        raise OIDCError("discovery failed: {}".format(e))
    if (doc.get("issuer") or "").rstrip("/") != _issuer():
        raise OIDCError("discovery issuer {!r} != OIDC_ISSUER {!r}".format(doc.get("issuer"), _issuer()))
    for field in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not doc.get(field):
            raise OIDCError("discovery document has no " + field)
    cache.set(key, doc, _DISCOVERY_TTL)
    return doc


def _jwks(force=False):
    key = "oidc:jwks:" + _issuer()
    keys = None if force else cache.get(key)
    if keys is None:
        try:
            resp = _http_get(discovery()["jwks_uri"])
            resp.raise_for_status()
            keys = resp.json().get("keys", [])
        except (requests.RequestException, ValueError) as e:
            raise OIDCError("fetching JWKS failed: {}".format(e))
        cache.set(key, keys, _DISCOVERY_TTL)
    return keys


# ── JWT verification (RS*, PS*, ES*; never "none" or HMAC) ───────────────────

def _b64url_decode(s):
    s = s.encode() if isinstance(s, str) else s
    return base64.urlsafe_b64decode(s + b"=" * (-len(s) % 4))


def _b64url_int(s):
    return int.from_bytes(_b64url_decode(s), "big")


def _public_key(jwk):
    from cryptography.hazmat.primitives.asymmetric import ec, rsa
    if jwk.get("kty") == "RSA":
        return rsa.RSAPublicNumbers(_b64url_int(jwk["e"]), _b64url_int(jwk["n"])).public_key()
    if jwk.get("kty") == "EC":
        curve = {"P-256": ec.SECP256R1(), "P-384": ec.SECP384R1(), "P-521": ec.SECP521R1()}[jwk["crv"]]
        return ec.EllipticCurvePublicNumbers(_b64url_int(jwk["x"]), _b64url_int(jwk["y"]), curve).public_key()
    raise OIDCError("unsupported key type {!r}".format(jwk.get("kty")))


def _verify_signature(alg, jwk, signing_input, signature):
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, padding
    from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

    m = re.fullmatch(r"(RS|PS|ES)(256|384|512)", alg or "")
    if not m:
        raise OIDCError("unsupported signing algorithm {!r}".format(alg))
    family, bits = m.groups()
    digest = {"256": hashes.SHA256(), "384": hashes.SHA384(), "512": hashes.SHA512()}[bits]
    key = _public_key(jwk)
    try:
        if family == "RS":
            key.verify(signature, signing_input, padding.PKCS1v15(), digest)
        elif family == "PS":
            key.verify(signature, signing_input,
                       padding.PSS(mgf=padding.MGF1(digest), salt_length=padding.PSS.DIGEST_LENGTH), digest)
        else:
            if jwk.get("kty") != "EC":
                raise OIDCError("ES signature with a non-EC key")
            half = len(signature) // 2
            der = encode_dss_signature(int.from_bytes(signature[:half], "big"),
                                       int.from_bytes(signature[half:], "big"))
            key.verify(der, signing_input, ec.ECDSA(digest))
    except InvalidSignature:
        raise OIDCError("bad token signature")
    except (TypeError, ValueError) as e:
        raise OIDCError("signature check failed: {}".format(e))


def verify_jwt(token):
    """Check a JWT's signature against the provider's keys; return its claims."""
    try:
        header_b64, payload_b64, sig_b64 = token.split(".")
        header = json.loads(_b64url_decode(header_b64))
        claims = json.loads(_b64url_decode(payload_b64))
        signature = _b64url_decode(sig_b64)
    except (ValueError, AttributeError) as e:
        raise OIDCError("malformed token: {}".format(e))
    alg, kid = header.get("alg"), header.get("kid")

    def candidates(keys):
        return [k for k in keys
                if (kid is None or k.get("kid") == kid) and k.get("use", "sig") == "sig"
                and (not k.get("alg") or k.get("alg") == alg)]

    keys = candidates(_jwks())
    if not keys:   # the provider may have rotated its keys since we cached them
        keys = candidates(_jwks(force=True))
    if not keys:
        raise OIDCError("no matching signing key for kid {!r}".format(kid))
    signing_input = "{}.{}".format(header_b64, payload_b64).encode()
    last = None
    for jwk in keys:
        try:
            _verify_signature(alg, jwk, signing_input, signature)
            return claims
        except OIDCError as e:
            last = e
    raise last


def validate_id_token(token, nonce):
    claims = verify_jwt(token)
    now = time.time()
    if (claims.get("iss") or "").rstrip("/") != _issuer():
        raise OIDCError("wrong issuer {!r}".format(claims.get("iss")))
    aud = claims.get("aud")
    auds = aud if isinstance(aud, list) else [aud]
    if settings.OIDC_CLIENT_ID not in auds:
        raise OIDCError("token not issued for this client (aud={!r})".format(aud))
    if len(auds) > 1 and claims.get("azp") != settings.OIDC_CLIENT_ID:
        raise OIDCError("azp does not match this client")
    try:
        exp = float(claims["exp"])
    except (KeyError, TypeError, ValueError):
        raise OIDCError("token has no valid exp")
    if exp < now - _CLOCK_LEEWAY:
        raise OIDCError("token expired")
    if float(claims.get("iat", now)) > now + _CLOCK_LEEWAY:
        raise OIDCError("token issued in the future")
    if not nonce or not secrets.compare_digest(str(claims.get("nonce", "")), nonce):
        raise OIDCError("nonce mismatch")
    if not claims.get("sub"):
        raise OIDCError("token has no sub")
    return claims


# ── Protocol steps ──────────────────────────────────────────────────────────

def _pkce_pair():
    verifier = secrets.token_urlsafe(64)
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


def _start(request, mode, next_url=""):
    """Remember this attempt in the session and redirect to the provider."""
    try:
        doc = discovery()
    except OIDCError as e:
        logger.warning("OIDC: %s", e)
        messages.error(request, "Couldn't reach {} right now. Please try again.".format(provider_name()))
        return redirect("login" if mode == "login" else "two_factor_settings")
    state, nonce = secrets.token_urlsafe(32), secrets.token_urlsafe(32)
    verifier, challenge = _pkce_pair()
    now = time.time()
    flows = {s: f for s, f in request.session.get(_SESSION_FLOWS, {}).items()
             if now - f.get("created", 0) < _FLOW_TTL}
    while len(flows) >= _MAX_PENDING_FLOWS:
        flows.pop(min(flows, key=lambda s: flows[s]["created"]))
    flows[state] = {
        "nonce": nonce, "verifier": verifier, "next": next_url, "mode": mode,
        "user": request.user.pk if mode == "connect" else None, "created": now,
    }
    request.session[_SESSION_FLOWS] = flows
    from urllib.parse import urlencode
    params = {
        "response_type": "code",
        "client_id": settings.OIDC_CLIENT_ID,
        "redirect_uri": _redirect_uri(request),
        "scope": settings.OIDC_SCOPES,
        "state": state,
        "nonce": nonce,
        "code_challenge": challenge,
        "code_challenge_method": "S256",
    }
    if mode == "connect":
        params["prompt"] = "login"   # make sure it's really them, not a lingering session
    sep = "&" if "?" in doc["authorization_endpoint"] else "?"
    return redirect(doc["authorization_endpoint"] + sep + urlencode(params))


def _exchange_code(request, code, verifier):
    doc = discovery()
    data = {
        "grant_type": "authorization_code",
        "code": code,
        "redirect_uri": _redirect_uri(request),
        "code_verifier": verifier,
    }
    kwargs = {"headers": {"Accept": "application/json"}}
    if settings.OIDC_TOKEN_AUTH_METHOD == "client_secret_post":
        data.update(client_id=settings.OIDC_CLIENT_ID, client_secret=settings.OIDC_CLIENT_SECRET)
    else:   # client_secret_basic, the Authelia default
        from urllib.parse import quote
        kwargs["auth"] = (quote(settings.OIDC_CLIENT_ID, safe=""), quote(settings.OIDC_CLIENT_SECRET, safe=""))
    try:
        resp = _http_post(doc["token_endpoint"], data=data, **kwargs)
        body = resp.json()
    except (requests.RequestException, ValueError) as e:
        raise OIDCError("token request failed: {}".format(e))
    if resp.status_code != 200 or "id_token" not in body:
        raise OIDCError("token endpoint said {} {}".format(resp.status_code, body.get("error", "")))
    return body


def _userinfo(access_token, sub):
    endpoint = discovery().get("userinfo_endpoint")
    if not endpoint or not access_token:
        return {}
    try:
        resp = _http_get(endpoint, headers={"Authorization": "Bearer " + access_token,
                                            "Accept": "application/json"})
        resp.raise_for_status()
        if resp.headers.get("Content-Type", "").startswith("application/jwt"):
            info = verify_jwt(resp.text.strip())
        else:
            info = resp.json()
    except (requests.RequestException, ValueError) as e:
        raise OIDCError("userinfo request failed: {}".format(e))
    if info.get("sub") != sub:
        raise OIDCError("userinfo sub does not match the ID token")
    return info


def provider_did_mfa(claims):
    """True if the provider says it used more than one factor (RFC 8176 amr)."""
    amr = claims.get("amr") or []
    if isinstance(amr, str):
        amr = [amr]
    amr = set(amr)
    return "mfa" in amr or ("pwd" in amr and bool(amr & _MFA_FACTORS))


# ── Account matching ──────────────────────────────────────────────────────

class SignInRefused(Exception):
    """Shown to the person as-is."""


def _groups(claims):
    g = claims.get(settings.OIDC_GROUPS_CLAIM) or []
    return {g} if isinstance(g, str) else set(g)


def _clean_username(value):
    value = re.sub(r"[^\w.@+-]", "", value or "")[:150]
    return value


def _check_groups(claims):
    allowed = set(settings.OIDC_ALLOWED_GROUPS)
    if allowed and not (_groups(claims) & allowed):
        raise SignInRefused("Your {} account isn't allowed to use Waypoint. Ask an admin for access."
                            .format(provider_name()))


def _sync_admin_flag(user, claims):
    group = settings.OIDC_ADMIN_GROUP
    if not group:
        return
    should_be_staff = group in _groups(claims)
    if user.is_staff != should_be_staff:
        user.is_staff = should_be_staff
        user.save(update_fields=["is_staff"])
        logger.info("OIDC: %s is_staff -> %s (group %s)", user.username, should_be_staff, group)


def _mark_email_verified(user, claims):
    if claims.get("email_verified") is True and claims.get("email") \
            and claims["email"].lower() == (user.email or "").lower():
        EmailVerification.objects.update_or_create(
            user=user, defaults={"verified": True, "verified_at": timezone.now()})


def _claimed_email(claims):
    return (claims.get("email") or "").strip()


def _claimed_username(claims):
    return _clean_username(claims.get(settings.OIDC_USERNAME_CLAIM) or "")


def _find_account(claims):
    """(user, identity) for this provider login, or None if no Waypoint account
    is connected to it. Only OIDC_LINK_BY_EMAIL may connect one here."""
    issuer, sub = _issuer(), claims["sub"]
    identity = OIDCIdentity.objects.select_related("user").filter(issuer=issuer, subject=sub).first()
    if identity:
        return identity.user, identity
    email = _claimed_email(claims)
    if not (settings.OIDC_LINK_BY_EMAIL and email and claims.get("email_verified") is True):
        return None
    same_email = list(User.objects.filter(email__iexact=email)[:2])
    if len(same_email) != 1:
        return None
    user = same_email[0]
    if OIDCIdentity.objects.filter(user=user, issuer=issuer).exists():
        raise SignInRefused("That Waypoint account is already connected to a different {} login."
                            .format(provider_name()))
    identity = OIDCIdentity.objects.create(user=user, issuer=issuer, subject=sub,
                                           email=email[:254], username=_claimed_username(claims))
    logger.info("OIDC: linked %s to existing user %s by verified email", sub, user.username)
    return user, identity


def _why_not_create(claims):
    """Why this provider login can't get a new account (shown as-is), or ""."""
    name, email, username = provider_name(), _claimed_email(claims), _claimed_username(claims)
    if not settings.OIDC_AUTO_CREATE_USERS:
        if settings.OIDC_DISABLE_LOCAL_LOGIN:
            return "New accounts can't be created with {} here. Ask an admin if you need one.".format(name)
        return "New here? Cancel and register for an account first."
    if email and User.objects.filter(email__iexact=email).exists():
        return "A Waypoint account with this email already exists."
    if not username:
        return "{} didn't send a username, so a new account can't be created.".format(name)
    if User.objects.filter(username__iexact=username).exists():
        return "The username “{}” is already taken on Waypoint.".format(username)
    if settings.REQUIRE_EMAIL_VERIFICATION and not email:
        return "{} didn't send an email address, which a new account needs.".format(name)
    return ""


def _create_account(claims):
    """Create the account the person asked for. Raises SignInRefused."""
    reason = _why_not_create(claims)
    if reason:
        raise SignInRefused(reason)
    email, username = _claimed_email(claims), _claimed_username(claims)
    verified = claims.get("email_verified") is True
    try:
        with transaction.atomic():
            user = User(username=username, email=email)
            user.set_unusable_password()   # signs in through the provider only
            user.save()
            identity = OIDCIdentity.objects.create(user=user, issuer=_issuer(), subject=claims["sub"],
                                                   email=email, username=username)
            EmailVerification.objects.create(
                user=user, verified=verified, verified_at=timezone.now() if verified else None)
    except IntegrityError:
        raise SignInRefused("Couldn't create your account just now. Please try again.")
    from .views import _make_admin_if_first
    _make_admin_if_first(user)   # same rule as registration: a fresh install's first account
    logger.info("OIDC: created user %s for %s", user.username, claims["sub"])
    return user, identity


def _set_pending(request, claims, nxt, id_token):
    keep = {"sub", "email", "email_verified", "amr", settings.OIDC_USERNAME_CLAIM, settings.OIDC_GROUPS_CLAIM}
    request.session[_SESSION_PENDING] = {
        "issuer": _issuer(), "created": time.time(), "next": nxt,
        "claims": {k: v for k, v in claims.items() if k in keep},
        "id_token": id_token if settings.OIDC_LOGOUT_FROM_PROVIDER else "",
    }


def pending_login(request):
    """The checked provider login waiting for the person's choice, or None."""
    pending = request.session.get(_SESSION_PENDING)
    if not pending:
        return None
    if not enabled() or pending["issuer"] != _issuer() or time.time() - pending["created"] > _PENDING_TTL:
        del request.session[_SESSION_PENDING]
        return None
    return pending


def _pending_context(pending):
    claims = pending["claims"]
    return {"sso_username": _claimed_username(claims), "sso_email": _claimed_email(claims)}


# ── Views ───────────────────────────────────────────────────────────────────

def _require_enabled():
    if not enabled():
        raise Http404("Single sign-on is not configured")


def oidc_login(request):
    """Start signing in with the provider."""
    _require_enabled()
    from .views import _safe_next
    if request.user.is_authenticated:
        return redirect("location_list")
    return _start(request, "login", _safe_next(request.GET.get("next", "")))


@login_required
@require_POST
def oidc_connect(request):
    """Connect the signed-in account to a provider login."""
    _require_enabled()
    return _start(request, "connect")


@login_required
@require_POST
def oidc_disconnect(request):
    _require_enabled()
    user = request.user
    if not user.has_usable_password() and not WebAuthnCredential.objects.filter(user=user).exists():
        messages.error(request, "You sign in only through {}, so it can't be disconnected — you'd be "
                                "locked out. Add a passkey first.".format(provider_name()))
        return redirect("two_factor_settings")
    deleted, _ = OIDCIdentity.objects.filter(user=user, issuer=_issuer()).delete()
    if deleted:
        from .views import _log
        _log(request, "delete", user, "Disconnected {} single sign-on".format(provider_name()))
        messages.success(request, "{} disconnected.".format(provider_name()))
    return redirect("two_factor_settings")


def oidc_callback(request):
    """The provider sends the browser back here with a code (or an error)."""
    _require_enabled()
    if not check_rate(request, "oidc_callback", 30, 300):
        messages.error(request, "Too many sign-in attempts. Please wait a few minutes.")
        return redirect("login")

    state = request.GET.get("state", "")
    flows = request.session.get(_SESSION_FLOWS, {})
    flow = flows.pop(state, None) if state else None
    request.session[_SESSION_FLOWS] = flows
    if not flow or time.time() - flow.get("created", 0) > _FLOW_TTL:
        messages.error(request, "That sign-in link has expired. Please try again.")
        return redirect("login" if not request.user.is_authenticated else "two_factor_settings")
    mode = flow["mode"]
    fail_to = "two_factor_settings" if mode == "connect" else "login"

    if request.GET.get("error"):
        if request.GET["error"] in ("access_denied", "login_required", "consent_required"):
            messages.info(request, "Sign-in with {} was cancelled.".format(provider_name()))
        else:
            logger.warning("OIDC: provider returned error %s: %s",
                           request.GET["error"], request.GET.get("error_description", "")[:200])
            messages.error(request, "{} couldn't sign you in. Please try again.".format(provider_name()))
        return redirect(fail_to)

    try:
        tokens = _exchange_code(request, request.GET.get("code", ""), flow["verifier"])
        claims = validate_id_token(tokens["id_token"], flow["nonce"])
        info = _userinfo(tokens.get("access_token"), claims["sub"])
        merged = {**info, **claims}   # ID token wins on conflicts (sub, amr, …)
    except OIDCError as e:
        logger.warning("OIDC: sign-in failed: %s", e)
        messages.error(request, "Sign-in with {} failed. Please try again.".format(provider_name()))
        return redirect(fail_to)

    if mode == "connect":
        return _finish_connect(request, flow, merged)
    return _finish_login(request, flow, merged, tokens["id_token"])


def _connect(request, user, claims):
    """Connect a checked provider login to `user`; tells them how it went."""
    name = provider_name()
    existing = OIDCIdentity.objects.filter(issuer=_issuer(), subject=claims["sub"]).first()
    if existing and existing.user_id != user.pk:
        messages.error(request, "That {} login is already connected to another Waypoint account.".format(name))
        return False
    if not existing:
        if OIDCIdentity.objects.filter(user=user, issuer=_issuer()).exists():
            messages.error(request, "Your account is already connected to a different {} login. "
                                    "Disconnect it first.".format(name))
            return False
        OIDCIdentity.objects.create(
            user=user, issuer=_issuer(), subject=claims["sub"],
            email=_claimed_email(claims)[:254], username=_claimed_username(claims))
        from .views import _log
        _log(request, "create", user, "Connected {} single sign-on".format(name))
    _mark_email_verified(user, claims)
    messages.success(request, "{} connected. You can now sign in with it.".format(name))
    return True


def _finish_connect(request, flow, claims):
    user = request.user
    if not user.is_authenticated or user.pk != flow["user"]:
        messages.error(request, "Your session changed during sign-in. Please try again.")
        return redirect("login")
    _connect(request, user, claims)
    return redirect("two_factor_settings")


def _finish_login(request, flow, claims, id_token):
    if request.user.is_authenticated:
        logout(request)   # never mix two people's sessions
    request.session.pop(_SESSION_PENDING, None)   # a newer sign-in replaces an unfinished one
    from .views import _safe_next
    nxt = _safe_next(flow.get("next") or "")
    try:
        _check_groups(claims)
        found = _find_account(claims)
        if not found:
            # Unknown here: ask before creating or linking anything.
            reason = _why_not_create(claims)
            if reason and settings.OIDC_DISABLE_LOCAL_LOGIN:
                raise SignInRefused(reason)   # nothing to choose from
            _set_pending(request, claims, nxt, id_token)
            return redirect("oidc_welcome")
    except SignInRefused as e:
        messages.error(request, str(e))
        return redirect("login")
    return _sign_in(request, *found, claims, nxt, id_token)


def _sign_in(request, user, identity, claims, nxt, id_token):
    if not user.is_active:
        messages.error(request, "This account has been deactivated.")
        return redirect("login")

    _sync_admin_flag(user, claims)
    _mark_email_verified(user, claims)
    identity.last_login_at = timezone.now()
    identity.save(update_fields=["last_login_at"])

    mfa_done = settings.OIDC_TRUST_PROVIDER_MFA and provider_did_mfa(claims)
    if user_has_mfa(user) and not mfa_done:
        # Same second step as a password sign-in.
        request.session["pre_2fa_user"] = user.pk
        request.session["pre_2fa_next"] = nxt
        return redirect("two_factor_verify")

    login(request, user, backend=_BACKEND)
    if mfa_done:
        request.session["twofa_ok"] = True   # satisfies the admin 2FA gate too
    if settings.OIDC_LOGOUT_FROM_PROVIDER:
        request.session[_SESSION_ID_TOKEN] = id_token
    return redirect(nxt or "location_list")


def _pending_expired(request):
    messages.info(request, "That {} sign-in has expired. Please try again.".format(provider_name()))
    return redirect("location_list" if request.user.is_authenticated else "login")


@never_cache
def oidc_welcome(request):
    """The provider login isn't connected to an account: link one or create one?"""
    _require_enabled()
    pending = pending_login(request)
    if not pending:
        return _pending_expired(request)
    if request.user.is_authenticated:
        return redirect("oidc_link")
    claims = pending["claims"]
    if request.method == "POST":
        action = request.POST.get("action")
        if action == "cancel":
            del request.session[_SESSION_PENDING]
            return redirect("login")
        if action == "create":
            try:
                user, identity = _create_account(claims)
            except SignInRefused as e:
                messages.error(request, str(e))
                return redirect("oidc_welcome")
            del request.session[_SESSION_PENDING]
            return _sign_in(request, user, identity, claims, pending["next"], pending["id_token"])
    return render(request, "registration/oidc_welcome.html", {
        **_pending_context(pending),
        "why_not_create": _why_not_create(claims),
    })


@never_cache
@login_required
def oidc_link(request):
    """After logging in to an existing account: confirm linking the two."""
    _require_enabled()
    pending = pending_login(request)
    if not pending:
        return _pending_expired(request)
    if request.method == "POST":
        del request.session[_SESSION_PENDING]
        if request.POST.get("action") == "link" and _connect(request, request.user, pending["claims"]) \
                and pending["id_token"]:
            request.session[_SESSION_ID_TOKEN] = pending["id_token"]
        return redirect(pending["next"] or "location_list")
    return render(request, "registration/oidc_link.html", _pending_context(pending))


def provider_logout_url(request, id_token):
    """Where to send the browser after a local sign-out, to also end the
    provider session (RP-initiated logout), or None."""
    if not (enabled() and settings.OIDC_LOGOUT_FROM_PROVIDER and id_token):
        return None
    try:
        endpoint = discovery().get("end_session_endpoint")
    except OIDCError:
        return None
    if not endpoint:
        return None
    from urllib.parse import urlencode
    scheme = "https" if (settings.HTTPS_ENABLED or request.is_secure()) else "http"
    params = urlencode({
        "id_token_hint": id_token,
        "client_id": settings.OIDC_CLIENT_ID,
        "post_logout_redirect_uri": "{}://{}{}".format(scheme, request.get_host(), reverse("login")),
    })
    return endpoint + ("&" if "?" in endpoint else "?") + params
