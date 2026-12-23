"""Linked accounts (review on each other's behalf)."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from ..models import AuditLog, Connection, ConnectToken, ItemReview, LocationReview

from .common import _log


# ── Linked accounts (one-to-one connections — review on each other's behalf) ──
# "Linked accounts" are a friends-list of direct, symmetric one-to-one links, NOT
# a group: being connected to B and to C never links B and C. Only directly
# connected users may post reviews on each other's behalf.

def linked_account_ids(user):
    """User ids DIRECTLY connected to `user` — exactly the people `user` may
    post reviews on behalf of (and who may post on `user`'s behalf). Not
    transitive: only first-degree connections."""
    lows = Connection.objects.filter(user_low=user).values_list("user_high_id", flat=True)
    highs = Connection.objects.filter(user_high=user).values_list("user_low_id", flat=True)
    return set(lows) | set(highs)


def _my_connect_token(user):
    token, _ = ConnectToken.objects.get_or_create(user=user)
    return token


@login_required
def linked_accounts(request):
    """The user's personal invite link + the list of people they're connected
    to one-to-one."""
    connected = list(User.objects.filter(pk__in=linked_account_ids(request.user)).order_by("username"))
    token = _my_connect_token(request.user)
    invite_url = request.build_absolute_uri(reverse("linked_account_connect", args=[token.token]))
    return render(request, "tracker/linked_accounts.html", {
        "connected": connected,
        "invite_url": invite_url,
    })


@login_required
def linked_account_connect(request, token):
    """Someone opened another user's personal invite link. Their own click on
    Approve creates the one-to-one connection between the two of them."""
    ct = get_object_or_404(ConnectToken.objects.select_related("user"), token=token)
    target = ct.user
    if target == request.user:
        messages.info(request, "That's your own invite link — share it with someone else.")
        return redirect("linked_accounts")
    already = target.pk in linked_account_ids(request.user)
    if request.method == "POST" and not already:
        low, high = Connection.ordered(request.user, target)
        Connection.objects.get_or_create(user_low=low, user_high=high)
        _log(request, AuditLog.ACTION_CREATE, request.user,
             'Linked account: connected with {}'.format(target.username))
        messages.success(request, "You're now connected with {}.".format(target.username))
        return redirect("linked_accounts")
    if already:
        messages.info(request, "You're already connected with {}.".format(target.username))
        return redirect("linked_accounts")
    return render(request, "tracker/linked_account_connect.html", {"target": target})


@login_required
@require_POST
def linked_account_invite_regenerate(request):
    """Rotate your personal invite link, invalidating the old one."""
    from ..models import _invite_token
    token = _my_connect_token(request.user)
    token.token = _invite_token()
    token.save(update_fields=["token"])
    _log(request, AuditLog.ACTION_UPDATE, request.user, "Regenerated linked-account invite link")
    messages.success(request, "Invite link regenerated — the old link no longer works.")
    return redirect("linked_accounts")


@login_required
@require_POST
def linked_account_disconnect(request, user_pk):
    """Remove a one-to-one connection (either side can do this)."""
    other = get_object_or_404(User, pk=user_pk)
    low, high = Connection.ordered(request.user, other)
    Connection.objects.filter(user_low=low, user_high=high).delete()
    _log(request, AuditLog.ACTION_DELETE, request.user,
         'Linked account: disconnected from {}'.format(other.username))
    messages.success(request, "Removed {} from your linked accounts.".format(other.username))
    return redirect("linked_accounts")


@login_required
def on_behalf_reviews(request):
    """Everything linked accounts have logged on the current user's behalf,
    newest first. Viewing this page marks the as-yet-unseen ones seen (that's
    what the login banner points at)."""
    loc = list(
        LocationReview.objects.filter(user=request.user, submitted_by__isnull=False)
        .exclude(submitted_by=request.user)
        .select_related("location", "submitted_by").order_by("-created_at")
    )
    items = list(
        ItemReview.objects.filter(user=request.user, submitted_by__isnull=False)
        .exclude(submitted_by=request.user)
        .select_related("item", "item__location", "submitted_by").order_by("-created_at")
    )

    entries = []
    for r in loc:
        entries.append({
            "kind": "Waypoint", "title": r.location.name,
            "url": reverse("location_detail", args=[r.location_id]),
            "by": r.submitted_by, "rating": r.rating, "notes": r.notes,
            "when": r.created_at, "is_new": not r.subject_seen,
        })
    for r in items:
        entries.append({
            "kind": "Dish", "title": "{} · {}".format(r.item.name, r.item.location.name),
            "url": reverse("location_detail", args=[r.item.location_id]),
            "by": r.submitted_by, "rating": r.rating, "notes": r.notes,
            "when": r.created_at, "is_new": not r.subject_seen,
        })
    entries.sort(key=lambda e: e["when"], reverse=True)

    # Mark the unseen ones seen now that we've shown them.
    LocationReview.objects.filter(
        user=request.user, submitted_by__isnull=False, subject_seen=False
    ).exclude(submitted_by=request.user).update(subject_seen=True)
    ItemReview.objects.filter(
        user=request.user, submitted_by__isnull=False, subject_seen=False
    ).exclude(submitted_by=request.user).update(subject_seen=True)

    return render(request, "tracker/on_behalf_reviews.html", {"entries": entries})
