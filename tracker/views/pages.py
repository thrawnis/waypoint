"""Static-ish pages: help, terms, robots.txt, the PWA service worker and offline page."""
import json

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.http import HttpResponse
from django.shortcuts import redirect, render
from django.views.decorators.http import require_POST

from ..models import TermsAcceptance

from .auth import _safe_next
from .common import _get_ip


# ── Help / glossary ───────────────────────────────────────────────────────────

@login_required
def help_page(request):
    """A glossary of the app's concepts with links to each feature. The content
    lives in templates/tracker/help.html; keep it updated when features change
    (its links use {% url %} so they follow route renames automatically)."""
    return render(request, "tracker/help.html")


# ── Terms of Service ──────────────────────────────────────────────────────────

def terms(request):
    """Show the Terms of Service and, for signed-in users, the accept/decline
    controls. The TermsAcceptanceMiddleware sends unaccepted users here."""
    current = settings.TERMS_VERSION
    accepted = None
    if request.user.is_authenticated:
        accepted = TermsAcceptance.objects.filter(user=request.user, version=current).first()
    return render(request, "legal/terms.html", {
        "terms_version": current,
        "accepted": accepted,
        "next": request.GET.get("next", ""),
    })


@login_required
@require_POST
def terms_accept(request):
    TermsAcceptance.objects.get_or_create(
        user=request.user,
        version=settings.TERMS_VERSION,
        defaults={"ip_address": _get_ip(request)},
    )
    request.session["tos_accepted_version"] = settings.TERMS_VERSION
    messages.success(request, "Thanks — you're all set.")
    nxt = _safe_next(request.POST.get("next", ""))
    if nxt:
        return redirect(nxt)
    return redirect("location_list")


@login_required
@require_POST
def terms_decline(request):
    logout(request)
    messages.info(request, "You must accept the Terms of Service to use Waypoint.")
    return redirect("login")


# ── robots.txt ─────────────────────────────────────────────────────────────────

def robots_txt(request):
    """Ask well-behaved crawlers to stay out entirely. Almost every page is
    behind login anyway (so nothing is indexable), but this makes the intent
    explicit for search engines and generic crawlers. Public by design."""
    from django.http import HttpResponse
    return HttpResponse("User-agent: *\nDisallow: /\n", content_type="text/plain")


def service_worker(request):
    """The PWA service worker. Must be served from the site root (not
    /static/) so its scope covers every page, and must not be cached long, so
    a deploy's new version is picked up on the next launch.

    The offline screen is rendered into the worker itself rather than fetched
    and cached at install time, so it's always there (no cache entry to lose,
    no sign-in redirect to cache by mistake) and it can't hold user data."""
    import json
    from django.template.loader import render_to_string
    from django.templatetags.static import static
    precache = [static(name) for name in PWA_PRECACHE]
    resp = render(request, "pwa/sw.js", {
        "version_json": json.dumps(settings.APP_VERSION),
        "static_prefix": settings.STATIC_URL,
        "static_prefix_json": json.dumps(settings.STATIC_URL),
        "media_prefix": settings.MEDIA_URL,
        "precache_json": json.dumps(precache),
        "offline_html_json": json.dumps(render_to_string("pwa/offline.html")),
    }, content_type="application/javascript")
    resp["Cache-Control"] = "no-cache"
    return resp


# Static files the service worker stores at install time. Only public,
# content-hashed build files belong here — never pages, API URLs or media.
PWA_PRECACHE = (
    "manifest.webmanifest",
    "icons/icon-192.png",
    "icons/icon-512.png",
    "icons/apple-touch-icon.png",
    "icons/favicon.svg",
    "js/pwa.js",
    "css/app.css",
    "vendor/htmx.min.js",
    "vendor/alpine.min.js",
)


def offline(request):
    """A preview of the "Can't reach the server" screen. The service worker
    doesn't fetch this; it has the same page built in (see service_worker)."""
    resp = render(request, "pwa/offline.html")
    resp["Cache-Control"] = "no-store"
    return resp
