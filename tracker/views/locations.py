"""Waypoints: list, detail, create/edit/delete, chains, GF votes, map data, geo/OSM search."""
import json
import math
import re
import urllib.request
import urllib.parse
from decimal import Decimal, ROUND_HALF_UP
from datetime import timedelta

from django.utils import timezone
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.core.cache import cache
from django.db.models import Avg, Count, Exists, OuterRef
from django.http import HttpResponseForbidden, JsonResponse
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from ..forms import ItemForm, LocationForm, LocationReviewForm, PhotoForm
from ..models import (
    AuditLog,
    ChainGroup,
    Collection,
    FriendGroup,
    FriendGroupMembership,
    GlutenFreeVote,
    Item,
    ItemReview,
    Location,
    LocationReview,
    OsmSearchCache,
    PrivateNote,
)
from ..permissions import can_edit_location, is_superuser_role
from ..ratelimit import ratelimit

from .auth import _safe_next
from .common import _get_ip, _location_diff, _log, can_delete
from .items import _annotated_items, _item_behalf_targets, _item_queryset_for_location
from .linked_accounts import linked_account_ids
from .reviews import _location_linked_targets
from .visits import _place_visits_context


# ── Friend group ratings ────────────────────────────────────────────────────
# Groups are private (see FriendGroup below); a waypoint's per-group rating
# breakdown is only ever computed relative to the CURRENT user's own group
# memberships, so it can never leak another user's group membership or another
# group's data — only groups the viewer is themselves a member of.

def _my_groups_with_members(user):
    """[(FriendGroup, {member user_id, ...}), ...] for every group `user` belongs to."""
    if not user.is_authenticated:
        return []
    group_ids = FriendGroupMembership.objects.filter(user=user).values_list("group_id", flat=True)
    groups = FriendGroup.objects.filter(pk__in=group_ids).order_by("name")
    return [
        (g, set(FriendGroupMembership.objects.filter(group=g).values_list("user_id", flat=True)))
        for g in groups
    ]


def _bulk_group_rating_breakdown(user, location_ids):
    """{location_id: [{'group': FriendGroup, 'avg': float, 'count': int}, ...]}
    — one query regardless of how many locations, restricted to the given ids."""
    my_groups = _my_groups_with_members(user)
    if not my_groups or not location_ids:
        return {}
    all_member_ids = set().union(*(ids for _, ids in my_groups))
    reviews = LocationReview.objects.filter(
        location_id__in=location_ids, user_id__in=all_member_ids
    ).values("location_id", "user_id", "rating")
    by_location = {}
    for r in reviews:
        by_location.setdefault(r["location_id"], []).append(r)
    result = {}
    for loc_id, revs in by_location.items():
        breakdown = []
        for group, member_ids in my_groups:
            ratings = [r["rating"] for r in revs if r["user_id"] in member_ids and r["rating"] is not None]
            if ratings:
                breakdown.append({
                    "group": group,
                    "avg": round(float(sum(ratings) / len(ratings)), 1),
                    "count": len(ratings),
                })
        if breakdown:
            result[loc_id] = breakdown
    return result


def _group_rating_summary_text(breakdown):
    """Compact one-liner for map popups/list cards/search results, where a
    full per-group breakdown would take up too much space."""
    if not breakdown:
        return None
    avgs = [b["avg"] for b in breakdown]
    if len(avgs) == 1:
        return "Group rating: {:.1f}".format(avgs[0])
    return "Group ratings range: {:.1f}–{:.1f}".format(min(avgs), max(avgs))


# ── Locations ─────────────────────────────────────────────────────────────────

def _has_activity(loc):
    """Whether anyone has recorded anything about this waypoint beyond saving
    it: a review or rating, a dish, a photo, GF status, or notes. Private notes
    only count for their own author, the only one who can see them. Expects
    loc annotated with user_review_count and has_my_private_note, and
    photos/items prefetched."""
    return bool(
        loc.user_review_count
        or loc.overall_rating is not None
        or loc.photos.all()
        or loc.items.all()
        or loc.gluten_free
        or loc.public_notes.strip()
        or loc.dietary_notes.strip()
        or loc.has_my_private_note
    )


@login_required
@ratelimit("home", 60, 60)
def location_list(request):
    my_reviews = LocationReview.objects.filter(location=OuterRef("pk"), user=request.user)
    locations = (
        Location.objects
        .prefetch_related("photos", "items", "collections")
        .annotate(
            user_avg_rating=Avg("reviews__rating"),
            user_review_count=Count("reviews", distinct=True),
            mine=Exists(my_reviews),
            has_my_private_note=Exists(
                PrivateNote.objects.filter(location=OuterRef("pk"), user=request.user)
            ),
        )
        .all()
    )

    # A compact, JSON-serialisable snapshot of every waypoint. The default
    # (list) view renders entirely from this payload client-side — sorting,
    # filtering and paging happen in the browser with no extra requests, so
    # loading the home page costs zero Google API calls.
    loc_list = list(locations)
    group_breakdowns = _bulk_group_rating_breakdown(request.user, [loc.pk for loc in loc_list])
    waypoints = []
    for loc in loc_list:
        rating = loc.user_avg_rating if loc.user_avg_rating is not None else loc.overall_rating
        first_photo = next(iter(loc.photos.all()), None)
        loc.has_activity = _has_activity(loc)
        waypoints.append({
            "id": loc.pk,
            "name": loc.name,
            "gluten_free": loc.gluten_free,
            "mine": bool(loc.mine),
            "active": loc.has_activity,
            "rating": round(float(rating), 1) if rating else None,
            "review_count": loc.user_review_count,
            "google_place_id": loc.google_place_id or "",
            "group_rating_summary": _group_rating_summary_text(group_breakdowns.get(loc.pk)),
            "lat": float(loc.latitude) if loc.latitude is not None else None,
            "lng": float(loc.longitude) if loc.longitude is not None else None,
            "city": loc.city,
            "state": loc.state,
            "address": loc.address,
            "photo": first_photo.thumb_url if first_photo else None,
            "created": int(loc.created_at.timestamp()),
            "url": "/locations/{}/".format(loc.pk),
        })

    return render(request, "tracker/location_list.html", {
        "locations": locations,
        "waypoints": waypoints,
        "gf_choices": Location.GF_CHOICES,
    })


@login_required
@ratelimit("loc_detail", 90, 60)
def location_detail(request, pk):
    location = get_object_or_404(
        Location.objects.prefetch_related(
            "photos", "items__reviews__user", "items__reviews__submitted_by",
            "reviews__user", "reviews__submitted_by", "collections",
        ),
        pk=pk,
    )
    my_review = location.reviews.filter(user=request.user).first()
    my_item_reviews = {
        rev.item_id: rev
        for rev in ItemReview.objects.filter(
            item__in=_item_queryset_for_location(location), user=request.user
        ).select_related("item")
    }
    # "Rate Me!" from the map lands here with ?rate=1 to open the review form
    open_review = request.GET.get("rate") == "1"
    gf_my_vote = location.gf_votes.filter(user=request.user).first()

    # Chain-linking: other waypoints with the same name (case-insensitive) not
    # already in this one's chain group — candidates to link as branches of
    # the same chain. And the branches already linked, if any.
    chain_candidates = Location.objects.filter(name__iexact=location.name).exclude(pk=location.pk)
    if location.chain_group_id:
        chain_candidates = chain_candidates.exclude(chain_group_id=location.chain_group_id)
    chain_candidates = list(chain_candidates.order_by("city", "address")[:20])
    chain_linked = (
        list(location.chain_group.locations.exclude(pk=location.pk).order_by("city", "address"))
        if location.chain_group_id else []
    )

    group_rating_breakdown = _bulk_group_rating_breakdown(request.user, [location.pk]).get(location.pk, [])

    # Public, superuser/admin-featured collections this waypoint belongs to
    # (e.g. a company's "Food Trucks" list) — linked from the page for anyone
    # to discover the rest of the collection's waypoints from here.
    featured_collections = location.collections.filter(is_public=True, is_featured=True)

    # Materialized once so the items_section partial and its on-behalf targets
    # agree on the same list.
    items = list(_annotated_items(location))

    return render(request, "tracker/location_detail.html", {
        "location": location,
        "my_private_note": _my_private_note_text(request.user, location),
        **_place_visits_context(request.user, location),
        "item_form": ItemForm(),
        "photo_form": PhotoForm(location=location),
        "my_review": my_review,
        "gf_my_vote": gf_my_vote,
        "all_collections": Collection.objects.filter(created_by=request.user),
        # Needed by the items_section partial so existing dishes render on load
        "items": items,
        "item_behalf_targets": _item_behalf_targets(request, location, items),
        "linked_targets": _location_linked_targets(request, location),
        "linked_ids": linked_account_ids(request.user),
        "my_reviews": my_item_reviews,
        # Auto-open the location review form when arriving via "Rate Me!"
        "open_review": open_review,
        "location_review_form": LocationReviewForm(instance=my_review) if open_review else None,
        "chain_candidates": chain_candidates,
        "chain_linked": chain_linked,
        "group_rating_breakdown": group_rating_breakdown,
        "can_edit": can_edit_location(request.user, location),
        "featured_collections": featured_collections,
    })


def _my_private_note_text(user, location):
    note = PrivateNote.objects.filter(user=user, location=location).first() if location else None
    return note.text if note else ""


def _save_private_note(user, location, text):
    """Set (or, when blank, delete) the user's own note on a place. Deliberately
    never audit-logged: the audit log is visible to admins."""
    text = (text or "").strip()
    if text:
        PrivateNote.objects.update_or_create(user=user, location=location, defaults={"text": text})
    else:
        PrivateNote.objects.filter(user=user, location=location).delete()


@login_required
@require_POST
def private_note_save(request, pk):
    location = get_object_or_404(Location, pk=pk)
    _save_private_note(request.user, location, (request.POST.get("text") or "")[:5000])
    return render(request, "tracker/partials/private_note.html", {
        "location": location,
        "my_private_note": _my_private_note_text(request.user, location),
    })


@login_required
def location_create(request):
    prefill = {f: request.GET[f] for f in [
        'name','address','latitude','longitude','city','state',
        'gluten_free','dietary_notes','google_place_id',
    ] if request.GET.get(f)}
    unlock = is_superuser_role(request.user)
    form = LocationForm(request.POST or None, initial=prefill or None, unlock_google_fields=unlock)
    if request.method == "POST" and form.is_valid():
        location = form.save(commit=False)
        location.created_by = request.user
        location.save()
        _save_private_note(request.user, location, request.POST.get("my_private_note"))
        _log(request, AuditLog.ACTION_CREATE, location, 'Created location "{}"'.format(location.name))
        messages.success(request, "Waypoint added.")
        return redirect("location_detail", pk=location.pk)
    return render(request, "tracker/location_form.html", {
        "form": form, "action": "Add",
        "my_private_note": request.POST.get("my_private_note", ""),
    })


@login_required
@require_POST
def rate_poi(request):
    """Get-or-create a waypoint from a Google POI, then open its rating form.

    Reached from the map's "Rate Me!" button. Matches an existing waypoint by
    Google Place ID so the same POI isn't duplicated on repeated rating.
    """
    place_id = (request.POST.get("google_place_id") or "").strip()
    name = (request.POST.get("name") or "").strip()[:255]

    location = Location.objects.filter(google_place_id=place_id).first() if place_id else None
    if location is None:
        if not name:
            messages.error(request, "Couldn't identify that place to rate.")
            return redirect("location_list")
        location = Location.objects.create(
            name=name,
            latitude=request.POST.get("latitude") or None,
            longitude=request.POST.get("longitude") or None,
            address=(request.POST.get("address") or "").strip(),
            google_place_id=place_id,
            created_by=request.user,
        )
        _log(request, AuditLog.ACTION_CREATE, location,
             'Added "{}" from the map to rate it'.format(location.name))

    return redirect("{}?rate=1#location-reviews".format(
        reverse("location_detail", args=[location.pk])))


@login_required
def location_edit(request, pk):
    location = get_object_or_404(Location, pk=pk)
    if not can_edit_location(request.user, location):
        return HttpResponseForbidden("Only the creator, a superuser, or an admin can edit this waypoint.")
    unlock = is_superuser_role(request.user)
    if request.method == "POST":
        # Snapshot the stored values BEFORE binding — ModelForm.is_valid()
        # mutates `location` in place, so we'd otherwise diff it against itself.
        old = Location.objects.get(pk=location.pk)
        form = LocationForm(request.POST, instance=location, unlock_google_fields=unlock)
        if form.is_valid():
            diff = _location_diff(old, form.cleaned_data)
            form.save()
            _save_private_note(request.user, location, request.POST.get("my_private_note"))
            if diff != "No changes detected":   # only log real changes
                _log(request, AuditLog.ACTION_UPDATE, location, diff)
            messages.success(request, "Waypoint updated.")
            return redirect("location_detail", pk=location.pk)
    else:
        form = LocationForm(instance=location, unlock_google_fields=unlock)
    return render(request, "tracker/location_form.html", {
        "form": form,
        "action": "Edit",
        "location": location,
        # True when a superuser/admin is editing a normally-locked Google POI
        "admin_override": unlock and bool(location.google_place_id),
        "my_private_note": (request.POST.get("my_private_note", "") if request.method == "POST"
                            else _my_private_note_text(request.user, location)),
    })


@login_required
def location_delete(request, pk):
    location = get_object_or_404(Location, pk=pk)
    if not can_delete(request.user, location.created_by):
        return HttpResponseForbidden("Only the creator, a superuser, or an admin can delete this waypoint.")
    # Lets the admin dashboard link here with ?next=... so deleting (or
    # cancelling) returns there instead of always landing on location_list.
    nxt = _safe_next(request.POST.get("next") or request.GET.get("next") or "")
    if request.method == "POST":
        reason = (request.POST.get("reason") or "").strip()
        if not reason:
            messages.error(request, "Please provide a reason for deleting this waypoint.")
            return render(request, "tracker/location_confirm_delete.html", {"location": location, "next": nxt})
        # If this location is chain-linked, items it happens to "own" (Item.
        # location) are still shared with the rest of the group — reassign
        # them to a surviving branch instead of letting CASCADE delete them.
        if location.chain_group_id:
            sibling = location.chain_group.locations.exclude(pk=location.pk).first()
            if sibling:
                Item.objects.filter(location=location).update(location=sibling)
        _log(
            request,
            AuditLog.ACTION_DELETE,
            location,
            'Deleted location "{}" — reason: {}'.format(location.name, reason),
        )
        location.delete()
        messages.success(request, "Waypoint deleted.")
        return redirect(nxt or "location_list")
    return render(request, "tracker/location_confirm_delete.html", {"location": location, "next": nxt})


def _merge_chain_group_items(group):
    """After grouping, collapse same-named (case-insensitive) items across
    the group's locations into one shared Item, moving reviews over (a user
    who'd already reviewed both copies keeps only the one on the survivor).
    Returns (merged_items, dropped_reviews) so the caller can audit-log the
    destructive part."""
    items = Item.objects.filter(location__chain_group_id=group.pk).order_by("pk")
    kept_by_name = {}
    merged_items = 0
    dropped_reviews = 0
    for item in items:
        key = item.name.strip().lower()
        keeper = kept_by_name.get(key)
        if keeper is None:
            kept_by_name[key] = item
            continue
        for review in item.reviews.all():
            if ItemReview.objects.filter(item=keeper, user_id=review.user_id).exists():
                review.delete()   # user already reviewed the surviving item — drop the dupe
                dropped_reviews += 1
            else:
                review.item = keeper
                review.save(update_fields=["item"])
        item.delete()
        merged_items += 1
    return merged_items, dropped_reviews


@login_required
@ratelimit("chain_search", 30, 60, json=True)
def location_chain_search(request, pk):
    """Name search (substring, not exact) for picking a waypoint to chain-link
    — unlike the auto-detected candidates on the location page, this isn't
    limited to waypoints sharing the exact same name (e.g. lets "Starbucks -
    Main St" find and link to "Starbucks Ocean Ave")."""
    location = get_object_or_404(Location, pk=pk)
    q = (request.GET.get("q") or "").strip()
    if len(q) < 2:
        return JsonResponse({"results": []})
    qs = Location.objects.exclude(pk=location.pk)
    if location.chain_group_id:
        qs = qs.exclude(chain_group_id=location.chain_group_id)
    qs = qs.filter(name__icontains=q).order_by("name")[:10]
    return JsonResponse({"results": [
        {"id": loc.pk, "name": loc.name, "city": loc.city, "state": loc.state}
        for loc in qs
    ]})


@login_required
@require_POST
def location_link(request, pk, target_pk):
    """Link two waypoints (e.g. two Burger King branches) into a shared chain
    group, so their items/dishes and item reviews are pooled. Location-level
    info (address, hours, its own rating/reviews) stays put."""
    location = get_object_or_404(Location, pk=pk)
    target = get_object_or_404(Location, pk=target_pk)
    # Linking is destructive (merges/deletes shared items + reviews globally),
    # so require edit rights on the waypoint being acted from.
    if not can_edit_location(request.user, location):
        return HttpResponseForbidden(
            "Only the creator, a superuser, or an admin can chain-link this waypoint."
        )

    if location.chain_group_id and target.chain_group_id:
        if location.chain_group_id != target.chain_group_id:
            old_group_id = target.chain_group_id
            Location.objects.filter(chain_group_id=old_group_id).update(chain_group_id=location.chain_group_id)
            ChainGroup.objects.filter(pk=old_group_id).delete()
    elif location.chain_group_id:
        target.chain_group_id = location.chain_group_id
        target.save(update_fields=["chain_group_id"])
    elif target.chain_group_id:
        location.chain_group_id = target.chain_group_id
        location.save(update_fields=["chain_group_id"])
    else:
        group = ChainGroup.objects.create()
        Location.objects.filter(pk__in=[location.pk, target.pk]).update(chain_group_id=group.pk)

    location.refresh_from_db()
    merged_items, dropped_reviews = _merge_chain_group_items(location.chain_group)
    detail = 'Linked "{}" with "{}" as the same chain'.format(location.name, target.name)
    if merged_items or dropped_reviews:
        detail += " (merged {} duplicate item(s), dropped {} duplicate review(s))".format(
            merged_items, dropped_reviews)
    _log(request, AuditLog.ACTION_UPDATE, location, detail)
    messages.success(request, 'Linked with "{}" — their items/dishes are now shared.'.format(target.name))
    return redirect("location_detail", pk=location.pk)


@login_required
@require_POST
def location_unlink(request, pk):
    """Remove this waypoint from its chain group. Items it originally added
    stay with it; items only visible via other branches stop showing here.
    Superuser/admin only — more restrictive than linking, since detaching can
    silently drop item reviews that were merged in when the chain was formed."""
    location = get_object_or_404(Location, pk=pk)
    if not is_superuser_role(request.user):
        return HttpResponseForbidden("Only a superuser or admin can detach a waypoint from its chain.")
    group = location.chain_group
    if not group:
        return redirect("location_detail", pk=location.pk)
    location.chain_group = None
    location.save(update_fields=["chain_group"])
    if group.locations.count() < 2:
        Location.objects.filter(chain_group_id=group.pk).update(chain_group_id=None)
        group.delete()
    _log(request, AuditLog.ACTION_UPDATE, location,
         'Unlinked "{}" from its chain group'.format(location.name))
    messages.success(request, "Unlinked from the chain group.")
    return redirect("location_detail", pk=location.pk)


@login_required
@require_POST
def gf_vote(request, pk):
    """Cast/toggle the current user's agree/disagree vote on a location's GF
    status. Re-voting the same way clears the vote. Re-renders the GF card."""
    location = get_object_or_404(Location, pk=pk)
    choice = request.POST.get("vote")   # "agree" | "disagree"
    existing = GlutenFreeVote.objects.filter(location=location, user=request.user).first()

    if choice in ("agree", "disagree"):
        agrees = choice == "agree"
        if existing and existing.agrees == agrees:
            existing.delete()                       # clicking the same vote un-votes
            detail = "Cleared GF vote"
        elif existing:
            existing.agrees = agrees
            existing.save(update_fields=["agrees", "updated_at"])
            detail = "Changed GF vote to {}".format(choice)
        else:
            GlutenFreeVote.objects.create(location=location, user=request.user, agrees=agrees)
            detail = "Voted {} on GF status".format(choice)
        _log(request, AuditLog.ACTION_UPDATE, location, detail)

    gf_my_vote = GlutenFreeVote.objects.filter(location=location, user=request.user).first()
    return render(request, "tracker/partials/gf_card.html", {
        "location": location, "gf_my_vote": gf_my_vote,
    })


@login_required
@ratelimit("geojson", 30, 60, json=True)
def locations_geojson(request):
    my_reviews = LocationReview.objects.filter(location=OuterRef("pk"), user=request.user)
    qs = (
        Location.objects
        .exclude(latitude=None).exclude(longitude=None)
        .annotate(
            user_avg_rating=Avg("reviews__rating"),
            num_reviews=Count("reviews", distinct=True),
            mine=Exists(my_reviews),
        )
        .prefetch_related("photos")
    )
    loc_list = list(qs)
    group_breakdowns = _bulk_group_rating_breakdown(request.user, [loc.pk for loc in loc_list])
    features = []
    for loc in loc_list:
        rating = loc.user_avg_rating if loc.user_avg_rating is not None else loc.overall_rating
        first_photo = next(iter(loc.photos.all()), None)
        features.append({
            "type": "Feature",
            "geometry": {
                "type": "Point",
                "coordinates": [float(loc.longitude), float(loc.latitude)],
            },
            "properties": {
                "id": loc.pk,
                "name": loc.name,
                "rating": str(round(rating, 1)) if rating else None,
                "review_count": loc.num_reviews,
                "group_rating_summary": _group_rating_summary_text(group_breakdowns.get(loc.pk)),
                "google_place_id": loc.google_place_id,
                "gluten_free": loc.gluten_free,
                "mine": loc.mine,
                "photo": first_photo.thumb_url if first_photo else None,
                "address": loc.address,
                "city": loc.city,
                "state": loc.state,
                "city_state": ", ".join(filter(None, [loc.city, loc.state])),
                "url": "/locations/{}/".format(loc.pk),
            },
        })
    return JsonResponse({"type": "FeatureCollection", "features": features})


# ── Server-side IP geolocation (fallback when browser denies location) ────────

_PRIVATE_PREFIXES = ("10.", "172.16.", "172.17.", "172.18.", "172.19.",
                     "172.20.", "172.21.", "172.22.", "172.23.", "172.24.",
                     "172.25.", "172.26.", "172.27.", "172.28.", "172.29.",
                     "172.30.", "172.31.", "192.168.")

@login_required
@ratelimit("geoip", 20, 60, json=True)
def geoip_view(request):
    ip = _get_ip(request) or ""
    is_private = ip in ("127.0.0.1", "::1") or any(ip.startswith(p) for p in _PRIVATE_PREFIXES)
    if is_private:
        return JsonResponse({"status": "private"})

    # Cache the result per IP so repeat locate attempts don't re-hit (and get
    # rate-limited by) the external service — they return the cached city.
    cache_key = f"geoip_result_{ip}"
    cached = cache.get(cache_key)
    if cached:
        return JsonResponse(cached)

    try:
        url = f"http://ip-api.com/json/{ip}?fields=status,message,lat,lon,city,regionName"
        with urllib.request.urlopen(url, timeout=5) as resp:
            data = json.loads(resp.read())
        if data.get("status") == "success":
            result = {
                "status": "ok",
                "lat": data["lat"],
                "lng": data["lon"],
                "city": data.get("city", ""),
                "region": data.get("regionName", ""),
            }
            cache.set(cache_key, result, 60 * 30)   # 30 minutes per IP
            return JsonResponse(result)
    except Exception:
        pass
    return JsonResponse({"status": "error"})


# ── OSM POI search (server-side proxy + 24-hour cache) ────────────────────────

_OSM_CACHE_TTL = timedelta(hours=24)
_OVERPASS_URL  = "https://overpass-api.de/api/interpreter"


def _round2(value):
    """Round a float to 2 dp as a Decimal (cache key)."""
    return Decimal(str(value)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)


@login_required
@ratelimit("osm_hour", 200, 3600, json=True)
@ratelimit("osm_min", 20, 60, json=True)
def osm_search(request):
    """
    Proxy for Overpass API with a 24-hour server-side cache.

    GET params: q, lat, lng, radius (metres, default 8047)
    Returns JSON: { cached: bool, fetched_at: iso, results: [...] }
    Each result mirrors the Overpass element with an extra 'dist_km' field
    computed server-side.
    """
    query    = request.GET.get("q", "").strip()
    try:
        lat    = float(request.GET.get("lat", 0))
        lng    = float(request.GET.get("lng", 0))
        radius = int(request.GET.get("radius", 8047))
    except (ValueError, TypeError):
        return JsonResponse({"error": "invalid params"}, status=400)

    if not query:
        return JsonResponse({"error": "q required"}, status=400)

    # ── Cache lookup ─────────────────────────────────────────────────────────
    clat = _round2(lat)
    clng = _round2(lng)

    cached = OsmSearchCache.objects.filter(
        query=query.lower(),
        center_lat=clat,
        center_lng=clng,
        radius_m=radius,
        fetched_at__gte=timezone.now() - _OSM_CACHE_TTL,
    ).first()

    if cached:
        return JsonResponse({
            "cached": True,
            "fetched_at": cached.fetched_at.isoformat(),
            "results": cached.results,
        })

    # ── Fetch from Overpass ───────────────────────────────────────────────────
    # Strip chars that break Overpass regex syntax
    q = re.sub(r'[\\"\[\](){}*+?.^$|]', '', query)
    overpass_q = (
        f'[out:json][timeout:25];('
        f'node["name"~"{q}",i](around:{radius},{lat},{lng});'
        f'way["name"~"{q}",i](around:{radius},{lat},{lng});'
        f'relation["name"~"{q}",i](around:{radius},{lat},{lng});'
        f');out center 200;'
    )

    try:
        # Overpass expects a form-encoded body: data=<query>
        form_body = urllib.parse.urlencode({'data': overpass_q}).encode()
        req = urllib.request.Request(
            _OVERPASS_URL,
            data=form_body,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=30) as resp:
            raw = json.loads(resp.read())
    except Exception as exc:
        return JsonResponse({"error": f"overpass unavailable: {exc}"}, status=502)

    # ── Compute distance + filter out no-coord elements ──────────────────────
    def _haversine(lat1, lon1, lat2, lon2):
        R = 6371.0
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        a = math.sin(dlat/2)**2 + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2)) * math.sin(dlon/2)**2
        return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    results = []
    for el in raw.get("elements", []):
        elat = el.get("lat") or (el.get("center") or {}).get("lat")
        elng = el.get("lon") or (el.get("center") or {}).get("lon")
        if elat is None or elng is None:
            continue
        el["dist_km"] = round(_haversine(lat, lng, elat, elng), 4)
        results.append(el)

    results.sort(key=lambda e: e["dist_km"])

    # ── Store / update cache ──────────────────────────────────────────────────
    OsmSearchCache.objects.update_or_create(
        query=query.lower(),
        center_lat=clat,
        center_lng=clng,
        radius_m=radius,
        defaults={"results": results, "fetched_at": timezone.now()},
    )

    return JsonResponse({
        "cached": False,
        "fetched_at": timezone.now().isoformat(),
        "results": results,
    })


# ── Duplicate detection API ───────────────────────────────────────────────────

@login_required
@ratelimit("check_dup", 60, 60, json=True)
def check_duplicate(request):
    """
    GET lat, lng[, exclude] → nearby existing waypoints within ~100 m,
    so the add form can warn before creating a duplicate.
    """
    try:
        lat = float(request.GET.get("lat"))
        lng = float(request.GET.get("lng"))
    except (TypeError, ValueError):
        return JsonResponse({"matches": []})
    exclude_pk = request.GET.get("exclude")

    # ~0.001° ≈ 111 m latitude; cheap bounding box first, then precise haversine
    box = 0.0015
    qs = Location.objects.filter(
        latitude__gte=lat - box, latitude__lte=lat + box,
        longitude__gte=lng - box, longitude__lte=lng + box,
    )
    if exclude_pk:
        qs = qs.exclude(pk=exclude_pk)

    def _haversine_m(lat1, lon1, lat2, lon2):
        R = 6371000.0
        dlat = math.radians(lat2 - lat1)
        dlon = math.radians(lon2 - lon1)
        a = (math.sin(dlat / 2) ** 2
             + math.cos(math.radians(lat1)) * math.cos(math.radians(lat2))
             * math.sin(dlon / 2) ** 2)
        return R * 2 * math.atan2(math.sqrt(a), math.sqrt(1 - a))

    matches = []
    for loc in qs:
        dist = _haversine_m(lat, lng, float(loc.latitude), float(loc.longitude))
        if dist <= 100:
            matches.append({
                "id": loc.pk,
                "name": loc.name,
                "distance_m": round(dist),
                "url": "/locations/{}/".format(loc.pk),
            })
    matches.sort(key=lambda m: m["distance_m"])
    return JsonResponse({"matches": matches[:5]})


# ── Places near me ────────────────────────────────────────────────────────────

@login_required
def near_me(request):
    """Nearest places to the device. The browser asks for the location and
    does the sorting itself (static/js/near.js): the location is never sent
    to the server, so it can't end up in logs."""
    places = []
    qs = (Location.objects.exclude(latitude=None).exclude(longitude=None)
          .annotate(user_avg_rating=Avg("reviews__rating")))
    for loc in qs:
        rating = loc.user_avg_rating if loc.user_avg_rating is not None else loc.overall_rating
        places.append({
            "id": loc.pk, "name": loc.name,
            "lat": float(loc.latitude), "lng": float(loc.longitude),
            "rating": round(float(rating), 1) if rating else None,
            "gluten_free": loc.gluten_free,
            "gf_label": loc.get_gluten_free_display() if loc.gluten_free else "",
            "city": loc.city, "url": reverse("location_detail", args=[loc.pk]),
        })
    return render(request, "tracker/near_me.html", {
        "places": places,
        "gf": request.GET.get("gf", "") if request.GET.get("gf") in ("options", "dedicated") else "",
    })
