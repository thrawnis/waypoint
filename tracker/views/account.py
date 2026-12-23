"""Your data: download everything Waypoint holds about you, or delete your account."""
import csv
import io
import json
import logging
import os
import tempfile
import time
import zipfile

from django.conf import settings
from django.contrib import messages
from django.contrib.auth import logout
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db import transaction
from django.http import FileResponse
from django.shortcuts import redirect, render
from django.utils import timezone
from django.views.decorators.http import require_POST

from ..models import (
    AuditLog, Collection, Connection, FriendGroup, FriendGroupMembership, GlutenFreeVote,
    ItemReview, Location, LocationReview, Photo, PrivateNote,
)
from ..ratelimit import check_rate, ratelimit

from .common import _log

logger = logging.getLogger(__name__)

# Accounts without a password (single sign-on only) prove it's them by having
# signed in within this many seconds.
RECENT_SIGN_IN_SECONDS = 10 * 60


def _iso(dt):
    return dt.isoformat() if dt else None


def _num(value):
    return float(value) if value is not None else None


def _place(loc):
    if loc is None:
        return None
    return {"id": loc.pk, "name": loc.name, "address": loc.address, "city": loc.city,
            "state": loc.state, "latitude": _num(loc.latitude), "longitude": _num(loc.longitude)}


def _signed_in_recently(request):
    at = request.session.get("signed_in_at")
    return bool(at) and time.time() - int(at) <= RECENT_SIGN_IN_SECONDS


def _is_last_admin(user):
    return user.is_staff and not User.objects.filter(is_staff=True, is_active=True).exclude(pk=user.pk).exists()


def _owned_counts(user):
    return {
        "reviews": LocationReview.objects.filter(user=user).count()
                   + ItemReview.objects.filter(user=user).count(),
        "notes": PrivateNote.objects.filter(user=user).count(),
        "photos": Photo.objects.filter(uploaded_by=user).count(),
        "collections": Collection.objects.filter(created_by=user).count(),
        "places_added": Location.objects.filter(created_by=user).count(),
    }


@login_required
def my_data(request):
    user = request.user
    return render(request, "registration/my_data.html", {
        "counts": _owned_counts(user),
        "has_password": user.has_usable_password(),
        "signed_in_recently": _signed_in_recently(request),
        "is_last_admin": _is_last_admin(user),
        "recent_minutes": RECENT_SIGN_IN_SECONDS // 60,
    })


# ── Download my data ──────────────────────────────────────────────────────────

def _collect(user):
    """Everything about `user`, as plain JSON-able structures, plus the photos
    to include as (zip path, Photo) pairs."""
    files = {}

    files["account.json"] = {
        "username": user.username,
        "email": user.email,
        "first_name": user.first_name,
        "last_name": user.last_name,
        "date_joined": _iso(user.date_joined),
        "last_login": _iso(user.last_login),
        "is_admin": user.is_staff,
        "email_verified": getattr(getattr(user, "email_verification", None), "verified", None),
        "terms_accepted": [{"version": t.version, "accepted_at": _iso(t.accepted_at)}
                           for t in user.terms_acceptances.order_by("accepted_at")],
        "passkeys": [{"name": c.name, "added": _iso(c.created_at), "last_used": _iso(c.last_used_at)}
                     for c in user.webauthn_credentials.order_by("created_at")],
        "authenticator_app": bool(getattr(user, "totp", None) and user.totp.confirmed),
        "single_sign_on": [{"provider": i.issuer, "email": i.email, "username": i.username,
                            "connected": _iso(i.created_at), "last_sign_in": _iso(i.last_login_at)}
                           for i in user.oidc_identities.all()],
        "groups": [{"name": m.group.name, "joined": _iso(m.joined_at)}
                   for m in FriendGroupMembership.objects.filter(user=user).select_related("group")],
        "linked_accounts": sorted(
            (c.user_high if c.user_low_id == user.pk else c.user_low).username
            for c in Connection.objects.filter(user_low=user) | Connection.objects.filter(user_high=user)
        ),
    }

    reviews = LocationReview.objects.filter(user=user).select_related("location", "submitted_by")
    files["place_reviews.json"] = [{
        "place": _place(r.location), "rating": _num(r.rating), "review": r.notes,
        "created": _iso(r.created_at), "updated": _iso(r.updated_at),
        "added_by_someone_else": r.submitted_by.username if r.submitted_by_id and r.submitted_by_id != user.pk else None,
    } for r in reviews]

    item_reviews = ItemReview.objects.filter(user=user).select_related("item__location", "submitted_by")
    files["item_reviews.json"] = [{
        "place": _place(r.item.location), "item": r.item.name, "rating": _num(r.rating),
        "review": r.notes, "private_notes": r.private_notes, "created": _iso(r.created_at),
        "updated": _iso(r.updated_at),
        "added_by_someone_else": r.submitted_by.username if r.submitted_by_id and r.submitted_by_id != user.pk else None,
    } for r in item_reviews]

    files["reviews_you_added_for_others.json"] = (
        [{"for": r.user.username, "place": r.location.name, "rating": _num(r.rating), "created": _iso(r.created_at)}
         for r in LocationReview.objects.filter(submitted_by=user).exclude(user=user).select_related("user", "location")]
        + [{"for": r.user.username, "place": r.item.location.name, "item": r.item.name,
            "rating": _num(r.rating), "created": _iso(r.created_at)}
           for r in ItemReview.objects.filter(submitted_by=user).exclude(user=user).select_related("user", "item__location")]
    )

    files["private_notes.json"] = [{
        "place": _place(n.location), "note": n.text, "updated": _iso(n.updated_at),
    } for n in PrivateNote.objects.filter(user=user).select_related("location")]

    files["gluten_free_votes.json"] = [{
        "place": _place(v.location), "agrees_gluten_free": v.agrees, "updated": _iso(v.updated_at),
    } for v in GlutenFreeVote.objects.filter(user=user).select_related("location")]

    files["collections.json"] = [{
        "name": c.name, "description": c.description, "public": c.is_public, "created": _iso(c.created_at),
        "places": [_place(loc) for loc in c.locations.all()],
    } for c in Collection.objects.filter(created_by=user).prefetch_related("locations")]

    files["places_you_added.json"] = [{
        **_place(loc), "gluten_free": loc.gluten_free,
        "dietary_notes": loc.dietary_notes, "public_notes": loc.public_notes, "created": _iso(loc.created_at),
    } for loc in Location.objects.filter(created_by=user)]

    photos = []
    photo_meta = []
    for p in Photo.objects.filter(uploaded_by=user).select_related("location", "item"):
        name = os.path.basename(p.image.name) if p.image else ""
        zip_name = "photos/{}-{}".format(p.pk, name) if name else ""
        if name:
            photos.append((zip_name, p))
        photo_meta.append({"file": zip_name or None, "place": p.location.name,
                           "item": p.item.name if p.item_id else None,
                           "caption": p.caption, "uploaded": _iso(p.uploaded_at)})
    files["photos.json"] = photo_meta

    for extra in _EXTRA_COLLECTORS:
        files.update(extra(user))
    return files, photos


# Later features (visits, push subscriptions, share links) register a
# function(user) -> {"name.json": data} here so the export stays complete.
_EXTRA_COLLECTORS = []


_README = """Your Waypoint data
==================

Downloaded {when} for the account "{username}".

account.json                       your account details, sign-in methods (no
                                   secrets), groups and linked accounts
place_reviews.json / .csv          your ratings and reviews of places
item_reviews.json                  your ratings and reviews of items/dishes
private_notes.json                 your private notes (only you could see these)
gluten_free_votes.json             your gluten-free votes
collections.json                   your collections
places_you_added.json              places you added (shared with everyone)
photos.json + photos/              photos you uploaded
reviews_you_added_for_others.json  reviews you added on a linked account's behalf
{extra}
Dates are ISO 8601 in UTC. Keep this file private: it contains your private
notes and email address.
"""


@login_required
@ratelimit("my_data", 5, 3600)
def download_my_data(request):
    user = request.user
    files, photos = _collect(user)

    # A temp file rather than memory: photos can add up. FileResponse streams
    # it and closes (deleting) it when done.
    out = tempfile.TemporaryFile()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as z:
        known = {"account.json", "place_reviews.json", "item_reviews.json", "private_notes.json",
                 "gluten_free_votes.json", "collections.json", "places_you_added.json", "photos.json",
                 "reviews_you_added_for_others.json"}
        extra = "".join("{:<35}see file\n".format(n) for n in sorted(files) if n not in known)
        z.writestr("README.txt", _README.format(
            when=timezone.now().strftime("%Y-%m-%d %H:%M UTC"), username=user.username, extra=extra))
        for name, data in files.items():
            z.writestr(name, json.dumps(data, indent=2, ensure_ascii=False))

        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["place", "address", "city", "state", "rating", "review", "created"])
        for r in files["place_reviews.json"]:
            p = r["place"] or {}
            w.writerow([_csv_cell(p.get("name")), _csv_cell(p.get("address")), _csv_cell(p.get("city")),
                        _csv_cell(p.get("state")), r["rating"], _csv_cell(r["review"]), r["created"]])
        z.writestr("place_reviews.csv", buf.getvalue())

        for zip_name, photo in photos:
            try:
                with photo.image.open("rb") as fh:
                    z.writestr(zip_name, fh.read(), compress_type=zipfile.ZIP_STORED)
            except (FileNotFoundError, OSError):
                logger.warning("my-data export: photo %s missing on disk", photo.pk)
    out.seek(0)

    stamp = timezone.now().strftime("%Y%m%d")
    resp = FileResponse(out, as_attachment=True, filename="waypoint-{}-{}.zip".format(user.username, stamp),
                        content_type="application/zip")
    resp["Cache-Control"] = "no-store"
    return resp


def _csv_cell(value):
    """Stop spreadsheet apps treating a review that starts with = + - @ as a formula."""
    value = "" if value is None else str(value)
    return "'" + value if value[:1] in ("=", "+", "-", "@", "\t", "\r") else value


# ── Delete my account ─────────────────────────────────────────────────────────

@login_required
@require_POST
def delete_account(request):
    user = request.user

    if not check_rate(request, "delete_account:{}".format(user.pk), 5, 900):
        messages.error(request, "Too many attempts. Try again in a few minutes.")
        return redirect("my_data")

    if request.POST.get("confirm_username", "").strip().lower() != user.username.lower():
        messages.error(request, "Type your username exactly to confirm.")
        return redirect("my_data")

    if user.has_usable_password():
        if not user.check_password(request.POST.get("password", "")):
            messages.error(request, "That password isn't right.")
            return redirect("my_data")
    elif not _signed_in_recently(request):
        messages.error(request, "For your safety, sign out and sign in again, then delete your account "
                                "within {} minutes.".format(RECENT_SIGN_IN_SECONDS // 60))
        return redirect("my_data")

    if _is_last_admin(user):
        messages.error(request, "You're the only admin. Make someone else an admin first, so the site "
                                "isn't left without one.")
        return redirect("my_data")

    username = user.username
    photo_files = []
    with transaction.atomic():
        # Your own content goes with you.
        for photo in Photo.objects.filter(uploaded_by=user):
            if photo.image:
                photo_files.append((photo.image.storage, photo.image.name))
        Photo.objects.filter(uploaded_by=user).delete()
        Collection.objects.filter(created_by=user).delete()
        # Groups you were the last member of would be left empty.
        lonely = [m.group_id for m in FriendGroupMembership.objects.filter(user=user)
                  if not FriendGroupMembership.objects.filter(group_id=m.group_id).exclude(user=user).exists()]
        FriendGroup.objects.filter(pk__in=lonely).delete()
        _log(request, AuditLog.ACTION_DELETE, user, 'Deleted their account "{}"'.format(username))
        # Reviews, notes, votes, memberships, sign-in methods etc. cascade.
        # Places you added stay for everyone else, with no name attached.
        user.delete()

    # Files last: only once the database change has committed.
    for storage, name in photo_files:
        try:
            storage.delete(name)
        except OSError:
            logger.warning("account delete: couldn't remove %s", name)

    logout(request)
    messages.success(request, "Your account and your data have been deleted.")
    return redirect("login")
