"""Sign-in, sign-out, two-factor (passkeys, TOTP), registration and email verification."""
import logging
import json

from django.conf import settings
from django.core import signing
from django.core.mail import send_mail
from django.utils import timezone
from django.contrib import messages
from django.contrib.auth import login, logout
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.contrib.auth.forms import AuthenticationForm
from django.contrib.auth.models import User
from django.http import HttpResponse, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from ..forms import RegisterForm
from .. import oidc, push
from ..models import (
    EmailVerification,
    PendingRegistration,
    TermsAcceptance,
    TOTPDevice,
    WebAuthnCredential,
)
from ..permissions import user_has_mfa
from ..ratelimit import ratelimit

from .common import _get_ip

logger = logging.getLogger(__name__)


# ── Auth ──────────────────────────────────────────────────────────────────────

def _safe_next(value):
    # url_has_allowed_host_and_scheme also rejects the backslash/`/\evil.com`
    # trick that a naive startswith("//") check misses.
    from django.utils.http import url_has_allowed_host_and_scheme
    if value and url_has_allowed_host_and_scheme(value, allowed_hosts=None):
        return value
    return ""


# Brute-force throttle for password login (mirrors the 2FA throttle). Keyed on
# username + client IP so one attacker can't lock out a victim globally, while
# still slowing credential-stuffing. Uses the cache backend (see the CACHES
# note in settings for multi-worker deployments).
_LOGIN_MAX_ATTEMPTS = 8
_LOGIN_WINDOW_SECONDS = 300   # 5 minutes


def _login_throttle_key(username, ip):
    return "login_fail_{}_{}".format((username or "").lower()[:150], ip or "")


def _login_throttled(username, ip):
    return cache.get(_login_throttle_key(username, ip), 0) >= _LOGIN_MAX_ATTEMPTS


def _login_record_failure(username, ip):
    key = _login_throttle_key(username, ip)
    try:
        cache.incr(key)
    except ValueError:
        cache.add(key, 1, _LOGIN_WINDOW_SECONDS)


def _login_clear(username, ip):
    cache.delete(_login_throttle_key(username, ip))


_PASSKEY_LOGIN_MAX_ATTEMPTS = 8
_PASSKEY_LOGIN_WINDOW_SECONDS = 300   # 5 minutes


def _passkey_login_throttled(ip):
    # Keyed by IP alone — there's no username to pair it with, since the
    # whole point of this flow is identifying the user from the credential.
    return cache.get(f"passkey_login_fail_{ip}", 0) >= _PASSKEY_LOGIN_MAX_ATTEMPTS


def _passkey_login_record_failure(ip):
    key = f"passkey_login_fail_{ip}"
    try:
        cache.incr(key)
    except ValueError:
        cache.add(key, 1, _PASSKEY_LOGIN_WINDOW_SECONDS)


def login_view(request):
    if request.user.is_authenticated:
        return redirect("location_list")
    form = AuthenticationForm(request, data=request.POST or None)
    nxt = _safe_next(request.POST.get("next") or request.GET.get("next") or "")
    # The page opens on the login buttons; go straight to the password form
    # after a failed attempt, or when asked for (the no-JavaScript link).
    ctx = {"form": form, "next": nxt,
           "show_password_form": request.method == "POST" or request.GET.get("method") == "password",
           # Logging in to link an existing account to a new SSO login.
           "linking_sso": nxt == reverse("oidc_link") and oidc.pending_login(request) is not None}
    if request.method == "POST" and settings.OIDC_DISABLE_LOCAL_LOGIN:
        # Single sign-on only (OIDC_DISABLE_LOCAL_LOGIN): the form isn't shown
        # and a posted password is refused.
        return redirect("login")
    if request.method == "POST":
        username = request.POST.get("username", "")
        ip = _get_ip(request)
        if _login_throttled(username, ip):
            messages.error(request, "Too many failed attempts. Please wait a few minutes and try again.")
            return render(request, "registration/login.html", ctx)
        if form.is_valid():
            _login_clear(username, ip)
            user = form.get_user()
            if user_has_mfa(user):
                # Password OK, but 2FA is enabled — require a passkey or
                # authenticator code before login.
                request.session["pre_2fa_user"] = user.pk
                request.session["pre_2fa_next"] = nxt
                return redirect("two_factor_verify")
            # No 2FA yet. Admins get forced into setup by the TwoFactorMiddleware.
            login(request, user)
            return redirect(nxt or "location_list")
        # Invalid credentials — count it toward the throttle.
        _login_record_failure(username, ip)
    return render(request, "registration/login.html", ctx)


def logout_view(request):
    from .. import oidc
    id_token = request.session.get("oidc_id_token")
    logout(request)
    # Optionally end the single sign-on session too (OIDC_LOGOUT_FROM_PROVIDER).
    return redirect(oidc.provider_logout_url(request, id_token) or "location_list")


# ── Two-factor authentication (passkey default, TOTP backup) ──────────────────

def _totp_qr_data_uri(secret, user):
    import io, base64, pyotp, qrcode
    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.email or user.username, issuer_name="Waypoint"
    )
    buf = io.BytesIO()
    qrcode.make(uri).save(buf, format="PNG")
    return "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode()


def _totp_valid(secret, code):
    import pyotp
    try:
        return pyotp.TOTP(secret).verify((code or "").strip().replace(" ", ""), valid_window=1)
    except Exception:
        return False


_2FA_MAX_ATTEMPTS = 6          # per window
_2FA_WINDOW_SECONDS = 300      # 5 minutes


def _twofa_throttled(user_pk):
    """True if this user has burned too many wrong codes/passkey attempts recently."""
    return cache.get(f"twofa_fail_{user_pk}", 0) >= _2FA_MAX_ATTEMPTS


def _twofa_record_failure(user_pk):
    key = f"twofa_fail_{user_pk}"
    try:
        cache.add(key, 0, _2FA_WINDOW_SECONDS)
        cache.incr(key)
    except ValueError:
        cache.set(key, 1, _2FA_WINDOW_SECONDS)


def _setup_target_user(request):
    """(user, pending) for whoever is in the middle of MFA setup: either a
    signed-in user adding a method (optionally, or because an admin was
    forced here post-login by TwoFactorMiddleware), or — mirroring
    two_factor_verify — someone whose password already checked out but who
    has no MFA configured yet and so isn't fully logged in here."""
    if request.user.is_authenticated:
        return request.user, False
    uid = request.session.get("pre_2fa_user")
    if uid:
        user = User.objects.filter(pk=uid).first()
        if user:
            return user, True
    return None, False


def _webauthn_rp_id(request):
    """Relying-party ID: just the current request's hostname (no scheme or
    port). Derived per-request rather than a fixed setting — a browser only
    ever accepts an rp_id equal to the page's own domain anyway, so there's
    nothing to configure beyond what's already serving the app."""
    return request.get_host().split(":")[0]


def _webauthn_origin(request):
    # Deliberately not request.is_secure(): some reverse-proxy setups forward
    # X-Forwarded-Proto inconsistently (e.g. a double hop producing "https,
    # http" rather than a clean "https"), which makes is_secure() return
    # False even though every real client reaches the site over HTTPS.
    # HTTPS_ENABLED already tells us that's the deployment's only mode, so
    # trust it over the per-request header for this specific check.
    scheme = "https" if (settings.HTTPS_ENABLED or request.is_secure()) else "http"
    return "{}://{}".format(scheme, request.get_host())


def _user_credential_descriptors(user):
    from webauthn.helpers.structs import PublicKeyCredentialDescriptor
    return [
        PublicKeyCredentialDescriptor(id=bytes(c.credential_id))
        for c in WebAuthnCredential.objects.filter(user=user)
    ]


def two_factor_verify(request):
    """Second login step: a passkey (the default method) or an authenticator
    code (the secondary one) — either satisfies it. Reached from login_view
    for users who have some MFA method enabled (they are not yet logged in
    here). The passkey ceremony itself runs via passkey_auth_options/
    passkey_auth_verify below; this view only ever handles the code form."""
    uid = request.session.get("pre_2fa_user")
    user = User.objects.filter(pk=uid).first() if uid else None
    has_passkey = user is not None and WebAuthnCredential.objects.filter(user=user).exists()
    device = (
        TOTPDevice.objects.filter(user_id=uid, confirmed=True).first()
        if user is not None else None
    )
    if user is None or (not has_passkey and not device):
        request.session.pop("pre_2fa_user", None)
        return redirect("login")
    error = None
    if request.method == "POST":
        if _twofa_throttled(uid):
            error = "Too many attempts — wait a few minutes and try again."
        elif device and _totp_valid(device.secret, request.POST.get("code", "")):
            nxt = _safe_next(request.session.pop("pre_2fa_next", "") or "")
            request.session.pop("pre_2fa_user", None)
            login(request, user)
            return redirect(nxt or "location_list")
        else:
            _twofa_record_failure(uid)
            error = "That code didn't match. Try again."
    return render(request, "registration/two_factor_verify.html", {
        "error": error,
        "has_passkey": has_passkey,
        "has_totp": device is not None,
    })


@require_POST
def passkey_auth_options(request):
    """Step 1 of the passkey login ceremony: generate a WebAuthn
    authentication challenge scoped to the pending user's own credentials."""
    uid = request.session.get("pre_2fa_user")
    user = User.objects.filter(pk=uid).first() if uid else None
    if user is None:
        return JsonResponse({"error": "Session expired — please log in again."}, status=400)
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers import bytes_to_base64url
    from webauthn.helpers.structs import UserVerificationRequirement

    options = generate_authentication_options(
        rp_id=_webauthn_rp_id(request),
        allow_credentials=_user_credential_descriptors(user),
        user_verification=UserVerificationRequirement.PREFERRED,
    )
    request.session["passkey_auth_challenge"] = bytes_to_base64url(options.challenge)
    return HttpResponse(options_to_json(options), content_type="application/json")


@require_POST
def passkey_auth_verify(request):
    """Step 2: verify the browser's assertion and, on success, complete login
    exactly like a correct TOTP code would."""
    uid = request.session.get("pre_2fa_user")
    user = User.objects.filter(pk=uid).first() if uid else None
    if user is None:
        return JsonResponse({"error": "Session expired — please log in again."}, status=400)
    if _twofa_throttled(uid):
        return JsonResponse({"error": "Too many attempts — wait a few minutes and try again."}, status=429)
    challenge_b64 = request.session.get("passkey_auth_challenge")
    if not challenge_b64:
        return JsonResponse({"error": "No pending passkey challenge — try again."}, status=400)
    try:
        body = json.loads(request.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"error": "Malformed request."}, status=400)

    from webauthn.helpers import base64url_to_bytes
    try:
        credential_id = base64url_to_bytes(body.get("rawId") or "")
    except Exception:
        return JsonResponse({"error": "Malformed credential."}, status=400)

    cred = WebAuthnCredential.objects.filter(user=user, credential_id=credential_id).first()
    if not cred:
        _twofa_record_failure(uid)
        return JsonResponse({"error": "Unrecognized passkey."}, status=400)

    from webauthn import verify_authentication_response
    try:
        verification = verify_authentication_response(
            credential=body,
            expected_challenge=base64url_to_bytes(challenge_b64),
            expected_rp_id=_webauthn_rp_id(request),
            expected_origin=_webauthn_origin(request),
            credential_public_key=bytes(cred.public_key),
            credential_current_sign_count=cred.sign_count,
        )
    except Exception:
        logger.exception("Passkey authentication verification failed for user %s", user.pk)
        _twofa_record_failure(uid)
        return JsonResponse({"error": "That passkey didn't verify. Try again."}, status=400)

    cred.sign_count = verification.new_sign_count
    cred.last_used_at = timezone.now()
    cred.save(update_fields=["sign_count", "last_used_at"])

    request.session.pop("passkey_auth_challenge", None)
    nxt = _safe_next(request.session.pop("pre_2fa_next", "") or "")
    request.session.pop("pre_2fa_user", None)
    login(request, user)
    return JsonResponse({"redirect": nxt or reverse("location_list")})


@require_POST
def passkey_login_options(request):
    """Passwordless sign-in, step 1: no username is collected at all — the
    browser is simply asked for any discoverable passkey it holds for this
    site (no allow_credentials list to narrow it down), and the credential
    it returns is what identifies the user in passkey_login_verify below."""
    if request.user.is_authenticated:
        return JsonResponse({"error": "Already signed in."}, status=400)
    if settings.OIDC_DISABLE_LOCAL_LOGIN:
        return JsonResponse({"error": "Use single sign-on to sign in."}, status=403)
    ip = _get_ip(request)
    if _passkey_login_throttled(ip):
        return JsonResponse({"error": "Too many attempts — wait a few minutes and try again."}, status=429)
    from webauthn import generate_authentication_options, options_to_json
    from webauthn.helpers import bytes_to_base64url
    from webauthn.helpers.structs import UserVerificationRequirement

    options = generate_authentication_options(
        rp_id=_webauthn_rp_id(request),
        # Required, not preferred: with no password involved at all, the
        # passkey's own user-verification (biometric/PIN) is the only proof
        # of presence this login has, so it can't be skipped.
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    request.session["passkey_login_challenge"] = bytes_to_base64url(options.challenge)
    return HttpResponse(options_to_json(options), content_type="application/json")


@require_POST
def passkey_login_verify(request):
    """Step 2: identify the user from the credential ID the browser returned
    (no username was ever submitted) and verify the assertion. This alone
    completes login — a passkey already satisfies MFA on its own, so unlike
    the password path, there's no separate two_factor_verify step after it."""
    if request.user.is_authenticated:
        return JsonResponse({"error": "Already signed in."}, status=400)
    if settings.OIDC_DISABLE_LOCAL_LOGIN:
        return JsonResponse({"error": "Use single sign-on to sign in."}, status=403)
    ip = _get_ip(request)
    if _passkey_login_throttled(ip):
        return JsonResponse({"error": "Too many attempts — wait a few minutes and try again."}, status=429)
    challenge_b64 = request.session.get("passkey_login_challenge")
    if not challenge_b64:
        return JsonResponse({"error": "No pending passkey challenge — try again."}, status=400)
    try:
        body = json.loads(request.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"error": "Malformed request."}, status=400)
    nxt = _safe_next(body.pop("_next", "") or "")

    from webauthn.helpers import base64url_to_bytes
    try:
        credential_id = base64url_to_bytes(body.get("rawId") or "")
    except Exception:
        return JsonResponse({"error": "Malformed credential."}, status=400)

    cred = WebAuthnCredential.objects.filter(credential_id=credential_id).select_related("user").first()
    if not cred:
        _passkey_login_record_failure(ip)
        return JsonResponse({"error": "Unrecognized passkey."}, status=400)

    from webauthn import verify_authentication_response
    try:
        verification = verify_authentication_response(
            credential=body,
            expected_challenge=base64url_to_bytes(challenge_b64),
            expected_rp_id=_webauthn_rp_id(request),
            expected_origin=_webauthn_origin(request),
            credential_public_key=bytes(cred.public_key),
            credential_current_sign_count=cred.sign_count,
            require_user_verification=True,
        )
    except Exception:
        logger.exception("Passwordless passkey login failed for credential %s", cred.pk)
        _passkey_login_record_failure(ip)
        return JsonResponse({"error": "That passkey didn't verify. Try again."}, status=400)

    cred.sign_count = verification.new_sign_count
    cred.last_used_at = timezone.now()
    cred.save(update_fields=["sign_count", "last_used_at"])

    request.session.pop("passkey_login_challenge", None)
    login(request, cred.user)
    return JsonResponse({"redirect": nxt or reverse("location_list")})


def two_factor_setup(request):
    """Entry point for setting up MFA: a passkey (the default/recommended
    method) or an authenticator app (the secondary one). Works both for a
    signed-in user adding a method optionally, and for an admin who was sent
    here (still pending login) because MFA is required."""
    user, pending = _setup_target_user(request)
    if user is None:
        return redirect("login")
    if user_has_mfa(user):
        # Already has a method — nothing to force. A pending user shouldn't
        # normally reach this page at all (login_view would have sent them
        # to verify instead), but don't strand them here if they do.
        return redirect("two_factor_verify" if pending else "two_factor_settings")
    return render(request, "registration/two_factor_setup.html", {"required": user.is_staff})


def two_factor_setup_totp(request):
    """Authenticator-app setup/confirm — the secondary MFA method."""
    import pyotp
    user, pending = _setup_target_user(request)
    if user is None:
        return redirect("login")

    device, _ = TOTPDevice.objects.get_or_create(
        user=user, defaults={"secret": pyotp.random_base32()}
    )
    if device.confirmed:
        return redirect("location_list" if pending else "two_factor_settings")

    error = None
    if request.method == "POST":
        if _totp_valid(device.secret, request.POST.get("code", "")):
            device.confirmed = True
            device.save(update_fields=["confirmed"])
            messages.success(request, "Two-factor authentication is now enabled.")
            if pending:
                nxt = _safe_next(request.session.pop("pre_2fa_next", "") or "")
                request.session.pop("pre_2fa_user", None)
                login(request, user)
                return redirect(nxt or "location_list")
            # Continue into the app rather than dead-ending on a settings page
            # (matters most for admins who were forced here mid-navigation).
            return redirect("location_list")
        error = "That code didn't match — check your device's time and try again."

    return render(request, "registration/two_factor_setup_totp.html", {
        "qr": _totp_qr_data_uri(device.secret, user),
        "secret": device.secret,
        "error": error,
        "required": user.is_staff,
    })


def two_factor_setup_passkey(request):
    """Passkey setup — the default MFA method. The actual WebAuthn ceremony
    runs client-side against passkey_register_options/passkey_register_verify
    below; this just renders the page (and confirms there's actually someone
    pending/signed-in to set it up for)."""
    user, pending = _setup_target_user(request)
    if user is None:
        return redirect("login")
    return render(request, "registration/two_factor_setup_passkey.html", {"required": user.is_staff})


@require_POST
def passkey_register_options(request):
    """Step 1 of registering a passkey: generate a WebAuthn registration
    challenge for whoever is mid-setup (see _setup_target_user)."""
    user, pending = _setup_target_user(request)
    if user is None:
        return JsonResponse({"error": "Please log in again."}, status=400)
    from webauthn import generate_registration_options, options_to_json
    from webauthn.helpers import bytes_to_base64url
    from webauthn.helpers.cose import COSEAlgorithmIdentifier
    from webauthn.helpers.structs import AuthenticatorSelectionCriteria, ResidentKeyRequirement

    options = generate_registration_options(
        rp_id=_webauthn_rp_id(request),
        rp_name="Waypoint",
        user_id=str(user.pk).encode(),
        user_name=user.username,
        user_display_name=user.email or user.username,
        exclude_credentials=_user_credential_descriptors(user),
        # Discoverable (resident) credentials are what let a browser offer
        # "sign in with a passkey" without a username typed in first.
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.PREFERRED,
        ),
        # ES256 only: offering the full default algorithm list (EdDSA, ES512,
        # various RSA variants) has been seen to make some passkey providers
        # (e.g. Bitwarden's) fail outright during creation with an opaque
        # vendor error, rather than just picking the one they do support.
        # ES256 alone is already supported essentially everywhere.
        supported_pub_key_algs=[COSEAlgorithmIdentifier.ECDSA_SHA_256],
    )
    request.session["passkey_reg_challenge"] = bytes_to_base64url(options.challenge)
    request.session["passkey_reg_user"] = user.pk
    return HttpResponse(options_to_json(options), content_type="application/json")


@require_POST
def passkey_register_verify(request):
    """Step 2: verify the browser's attestation response and save the
    resulting credential. For a pending (not-yet-logged-in) admin forced
    through setup, this also completes their login."""
    user, pending = _setup_target_user(request)
    if user is None or request.session.get("passkey_reg_user") != user.pk:
        return JsonResponse({"error": "Please log in again."}, status=400)
    challenge_b64 = request.session.get("passkey_reg_challenge")
    if not challenge_b64:
        return JsonResponse({"error": "No pending passkey registration — try again."}, status=400)
    try:
        body = json.loads(request.body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return JsonResponse({"error": "Malformed request."}, status=400)
    name = (body.pop("_name", "") or "").strip()[:100]

    from webauthn import verify_registration_response
    from webauthn.helpers import base64url_to_bytes
    try:
        verification = verify_registration_response(
            credential=body,
            expected_challenge=base64url_to_bytes(challenge_b64),
            expected_rp_id=_webauthn_rp_id(request),
            expected_origin=_webauthn_origin(request),
        )
    except Exception:
        logger.exception(
            "Passkey registration verification failed for user %s (rp_id=%r origin=%r)",
            user.pk, _webauthn_rp_id(request), _webauthn_origin(request),
        )
        return JsonResponse({"error": "That passkey couldn't be registered. Try again."}, status=400)

    WebAuthnCredential.objects.create(
        user=user,
        credential_id=verification.credential_id,
        public_key=verification.credential_public_key,
        sign_count=verification.sign_count,
        name=name,
    )
    request.session.pop("passkey_reg_challenge", None)
    request.session.pop("passkey_reg_user", None)

    redirect_url = reverse("two_factor_settings")
    if pending:
        nxt = _safe_next(request.session.pop("pre_2fa_next", "") or "")
        request.session.pop("pre_2fa_user", None)
        login(request, user)
        redirect_url = nxt or reverse("location_list")
    else:
        messages.success(request, "Passkey added.")
    return JsonResponse({"redirect": redirect_url})


@login_required
def two_factor_settings(request):
    passkeys = list(WebAuthnCredential.objects.filter(user=request.user))
    totp_enabled = TOTPDevice.objects.filter(user=request.user, confirmed=True).exists()
    sso_identity = None
    if settings.OIDC_ENABLED:
        from ..models import OIDCIdentity
        sso_identity = OIDCIdentity.objects.filter(
            user=request.user, issuer=settings.OIDC_ISSUER).first()
    return render(request, "registration/two_factor_settings.html", {
        "passkeys": passkeys,
        "totp_enabled": totp_enabled,
        "required": request.user.is_staff,
        "sso_identity": sso_identity,
        "sso_can_disconnect": request.user.has_usable_password() or bool(passkeys),
        "push_public_key": push.public_key_b64(),
        "push_devices": list(request.user.push_subscriptions.order_by("-created_at")),
    })


@login_required
@require_POST
def two_factor_disable(request):
    """Turns off the authenticator-app (TOTP) method specifically — a
    separate passkey, if any, is untouched. Blocked only if this would leave
    an admin with no MFA method at all."""
    if request.user.is_staff and not WebAuthnCredential.objects.filter(user=request.user).exists():
        messages.error(request, "Admins must have at least one MFA method — set up a passkey first.")
        return redirect("two_factor_settings")
    TOTPDevice.objects.filter(user=request.user).delete()
    messages.success(request, "Authenticator app disabled.")
    return redirect("two_factor_settings")


@login_required
@require_POST
def passkey_delete(request, pk):
    """Removes one passkey. Blocked only if this would leave an admin with no
    MFA method at all (another passkey or a confirmed TOTP device is fine)."""
    cred = get_object_or_404(WebAuthnCredential, pk=pk, user=request.user)
    if request.user.is_staff:
        other_passkey = WebAuthnCredential.objects.filter(user=request.user).exclude(pk=cred.pk).exists()
        totp_enabled = TOTPDevice.objects.filter(user=request.user, confirmed=True).exists()
        if not other_passkey and not totp_enabled:
            messages.error(request, "Admins must have at least one MFA method — set up another one first.")
            return redirect("two_factor_settings")
    cred.delete()
    messages.success(request, "Passkey removed.")
    return redirect("two_factor_settings")


def _make_admin_if_first(user):
    """The very first account to exist becomes the site admin automatically."""
    if User.objects.count() == 1:  # this user is the only one
        user.is_staff = True
        user.is_superuser = True
        user.save(update_fields=["is_staff", "is_superuser"])


@ratelimit("captcha", 40, 60)
def captcha_image(request):
    """Serve a fresh registration CAPTCHA, stashing the answer in the session.
    Public (registration is anonymous); rate-limited so it can't be hammered."""
    from time import time
    from .. import captcha as captcha_mod
    text = captcha_mod.make_text()
    request.session[captcha_mod.SESSION_ANSWER] = text
    request.session[captcha_mod.SESSION_TIME] = int(time())
    resp = HttpResponse(captcha_mod.render_image(text), content_type="image/png")
    resp["Cache-Control"] = "no-store, max-age=0, must-revalidate"
    return resp


def register_view(request):
    if request.user.is_authenticated:
        return redirect("location_list")
    if settings.OIDC_DISABLE_LOCAL_LOGIN:
        messages.info(request, "Accounts are created by signing in with {}.".format(settings.OIDC_PROVIDER_NAME))
        return redirect("login")
    form = RegisterForm(request.POST or None, request=request)
    if request.method == "POST" and form.is_valid():
        # One-time use: clear the solved challenge so it can't be replayed.
        from .. import captcha as captcha_mod
        request.session.pop(captcha_mod.SESSION_ANSWER, None)
        request.session.pop(captcha_mod.SESSION_TIME, None)
        if not settings.REQUIRE_EMAIL_VERIFICATION:
            # Verification disabled — create the account directly.
            user = form.save()
            _make_admin_if_first(user)
            # Deliberately no verified EmailVerification here: the address was
            # never confirmed, so if SMTP is enabled later this account must
            # verify like every other one.
            # Terms were agreed via the registration checkbox.
            TermsAcceptance.objects.get_or_create(
                user=user, version=settings.TERMS_VERSION,
                defaults={"ip_address": _get_ip(request)},
            )
            login(request, user)
            request.session["tos_accepted_version"] = settings.TERMS_VERSION
            messages.success(request, "Welcome, {}!".format(user.username))
            return redirect("location_list")

        # Verify-first: store a pending signup and email a confirmation link.
        # No User account is created until the email is confirmed.
        import secrets
        from django.contrib.auth.hashers import make_password
        PendingRegistration.objects.filter(email__iexact=form.cleaned_data["email"]).delete()
        pending = PendingRegistration.objects.create(
            username=form.cleaned_data["username"],
            email=form.cleaned_data["email"],
            password=make_password(form.cleaned_data["password1"]),
            token=secrets.token_urlsafe(32),
        )
        _send_registration_email(request, pending)
        return render(request, "registration/register_pending.html", {"email": pending.email})
    return render(request, "registration/register.html", {"form": form})


# ── Registration email confirmation (verify-first) ─────────────────────────────

_REGISTER_MAX_AGE_DAYS = 3


def _send_registration_email(request, pending):
    link = request.build_absolute_uri(
        "{}?token={}".format(reverse("register_confirm"), pending.token)
    )
    body = (
        "Hi {},\n\n"
        "Confirm your email to finish creating your Waypoint account:\n\n"
        "{}\n\n"
        "This link expires in {} days. If you didn't request this, ignore this email.\n".format(
            pending.username, link, _REGISTER_MAX_AGE_DAYS
        )
    )
    try:
        send_mail("Confirm your Waypoint registration", body,
                  settings.DEFAULT_FROM_EMAIL, [pending.email], fail_silently=False)
    except Exception:
        pass


def register_confirm(request):
    """Create the real account once the emailed link is opened."""
    token = request.GET.get("token", "")
    pending = PendingRegistration.objects.filter(token=token).first()
    if pending is None:
        messages.error(request, "That confirmation link is invalid or already used.")
        return redirect("register")

    if (timezone.now() - pending.created_at).days > _REGISTER_MAX_AGE_DAYS:
        pending.delete()
        messages.error(request, "That confirmation link has expired. Please register again.")
        return redirect("register")

    # Guard against the username/email being taken between request and confirm.
    if (User.objects.filter(username__iexact=pending.username).exists()
            or User.objects.filter(email__iexact=pending.email).exists()):
        pending.delete()
        messages.info(request, "That account already exists — please sign in.")
        return redirect("login")

    user = User(username=pending.username, email=pending.email, password=pending.password)
    user.save()
    _make_admin_if_first(user)
    EmailVerification.objects.create(user=user, verified=True, verified_at=timezone.now())
    # Terms were agreed via the registration checkbox.
    TermsAcceptance.objects.get_or_create(
        user=user, version=settings.TERMS_VERSION,
        defaults={"ip_address": _get_ip(request)},
    )
    pending.delete()
    login(request, user)
    request.session["email_verified"] = True
    request.session["tos_accepted_version"] = settings.TERMS_VERSION
    messages.success(request, "Welcome, {}! Your email is verified.".format(user.username))
    return redirect("location_list")


# ── Email verification ────────────────────────────────────────────────────────

_EMAIL_VERIFY_SALT = "wp-email-verify"
_EMAIL_VERIFY_MAX_AGE = 60 * 60 * 24 * 3   # 3 days


def _send_verification_email(request, user):
    if not user.email:
        return False
    token = signing.dumps({"uid": user.pk, "email": user.email}, salt=_EMAIL_VERIFY_SALT)
    link = request.build_absolute_uri(
        "{}?token={}".format(reverse("verify_email_confirm"), token)
    )
    body = (
        "Hi {},\n\n"
        "Please confirm your email address for Waypoint by opening this link:\n\n"
        "{}\n\n"
        "This link expires in 3 days. If you didn't create a Waypoint account, "
        "you can ignore this email.\n".format(user.username, link)
    )
    try:
        send_mail(
            "Confirm your Waypoint email",
            body,
            settings.DEFAULT_FROM_EMAIL,
            [user.email],
            fail_silently=False,
        )
        EmailVerification.objects.update_or_create(
            user=user, defaults={"last_sent_at": timezone.now()}
        )
        return True
    except Exception:
        return False


@login_required
def verify_email(request):
    """Landing page telling the user to check their email, with resend + the
    option to set/correct the address. The middleware sends them here."""
    ev, _ = EmailVerification.objects.get_or_create(user=request.user)
    if ev.verified:
        request.session["email_verified"] = True
        return redirect("location_list")
    # Existing accounts land here without ever having been sent a link (only
    # new signups get one up front), so send the first one automatically.
    sent = ev.last_sent_at is not None
    if not sent and request.user.email:
        sent = _send_verification_email(request, request.user)
    return render(request, "registration/verify_email.html", {
        "email": request.user.email,
        "sent": sent,
    })


_EMAIL_RESEND_COOLDOWN_SECONDS = 60


@require_POST
@login_required
def verify_email_resend(request):
    ev = EmailVerification.objects.filter(user=request.user).first()
    if ev and ev.last_sent_at and (
        timezone.now() - ev.last_sent_at
    ).total_seconds() < _EMAIL_RESEND_COOLDOWN_SECONDS:
        messages.error(request, "A link was just sent — wait a minute before requesting another.")
        return redirect("verify_email")
    # Allow the user to set/correct their email here if it's missing or wrong.
    new_email = (request.POST.get("email") or "").strip()
    if new_email and new_email.lower() != (request.user.email or "").lower():
        from django.core.exceptions import ValidationError
        from django.core.validators import validate_email
        try:
            validate_email(new_email)
        except ValidationError:
            messages.error(request, "That doesn't look like a valid email address.")
            return redirect("verify_email")
        if User.objects.filter(email__iexact=new_email).exclude(pk=request.user.pk).exists():
            messages.error(request, "That email is already in use by another account.")
            return redirect("verify_email")
        request.user.email = new_email
        request.user.save(update_fields=["email"])
        # A new address is unconfirmed, even if the old one had been verified.
        EmailVerification.objects.update_or_create(
            user=request.user, defaults={"verified": False, "verified_at": None}
        )
        request.session.pop("email_verified", None)
    if _send_verification_email(request, request.user):
        messages.success(request, "Verification email sent to {}.".format(request.user.email))
    else:
        messages.error(request, "Couldn't send the email — add a valid address below.")
    return redirect("verify_email")


def verify_email_confirm(request):
    """Validate the emailed token and mark the user's email verified. Works
    even if the user is logged out (the token identifies the account)."""
    token = request.GET.get("token", "")
    try:
        data = signing.loads(token, salt=_EMAIL_VERIFY_SALT, max_age=_EMAIL_VERIFY_MAX_AGE)
        user = User.objects.get(pk=data["uid"])
        if user.email != data["email"]:
            raise ValueError("email changed")
    except Exception:
        messages.error(request, "That verification link is invalid or has expired. Please resend.")
        return redirect("verify_email" if request.user.is_authenticated else "login")

    EmailVerification.objects.update_or_create(
        user=user, defaults={"verified": True, "verified_at": timezone.now()}
    )
    if request.user.is_authenticated and request.user.pk == user.pk:
        request.session["email_verified"] = True
    messages.success(request, "Your email is verified — thanks!")
    return redirect("location_list" if request.user.is_authenticated else "login")
