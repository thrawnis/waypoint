"""Friend groups: membership, invites and join requests."""
from django.utils import timezone
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db.models import Avg
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from .. import push
from ..models import (
    AuditLog,
    FriendGroup,
    FriendGroupJoinRequest,
    FriendGroupMembership,
    Location,
    LocationReview,
)

from .common import _log
from .locations import _bulk_group_rating_breakdown


# ── Friend groups ────────────────────────────────────────────────────────────
# Private, invite-only groups. There is no public directory or search — the
# only way in is a member sharing the group's invite link (a random token,
# not the group name), and even then a requester sees only the group's name
# and member count until an existing member approves their join request.

def _is_group_member(user, group):
    return group.memberships.filter(user=user).exists()


@login_required
def group_list(request):
    """The current user's own groups only."""
    groups = FriendGroup.objects.filter(memberships__user=request.user).order_by("name")
    if request.method == "POST":
        name = (request.POST.get("name") or "").strip()
        if not name:
            messages.error(request, "Please enter a group name.")
        else:
            group = FriendGroup.objects.create(name=name, created_by=request.user)
            FriendGroupMembership.objects.create(group=group, user=request.user)
            _log(request, AuditLog.ACTION_CREATE, group, 'Created group "{}"'.format(group.name))
            messages.success(request, 'Group "{}" created.'.format(group.name))
            return redirect("group_detail", pk=group.pk)
    return render(request, "tracker/group_list.html", {"groups": groups})


@login_required
def group_detail(request, pk):
    group = get_object_or_404(FriendGroup, pk=pk)
    if not _is_group_member(request.user, group):
        return HttpResponseForbidden("You're not a member of this group.")

    members = User.objects.filter(friend_group_memberships__group=group).order_by("username")
    pending_requests = list(
        group.join_requests.filter(status=FriendGroupJoinRequest.STATUS_PENDING).select_related("user")
    )

    member_ids = set(members.values_list("pk", flat=True))
    rated_location_ids = list(
        LocationReview.objects.filter(user_id__in=member_ids).values_list("location_id", flat=True).distinct()
    )
    locations = (
        Location.objects.filter(pk__in=rated_location_ids)
        .annotate(user_avg_rating=Avg("reviews__rating"))
        .order_by("name")
    )
    # Breakdown is always relative to the VIEWER's own group memberships (not
    # just this group), so it's consistent with what shows on the waypoint
    # detail page and never depends on which group's page you're looking at.
    group_breakdowns = _bulk_group_rating_breakdown(request.user, rated_location_ids)
    waypoints = [
        {
            "location": loc,
            "system_rating": round(float(loc.user_avg_rating if loc.user_avg_rating is not None else loc.overall_rating), 1)
                if (loc.user_avg_rating is not None or loc.overall_rating) else None,
            "breakdown": group_breakdowns.get(loc.pk, []),
        }
        for loc in locations
    ]

    invite_url = request.build_absolute_uri(reverse("group_invite_preview", args=[group.invite_token]))

    return render(request, "tracker/group_detail.html", {
        "group": group,
        "members": members,
        "pending_requests": pending_requests,
        "waypoints": waypoints,
        "invite_url": invite_url,
    })


@login_required
def group_invite_preview(request, token):
    """What a non-member sees from an invite link: name + member count only."""
    group = get_object_or_404(FriendGroup, invite_token=token)
    if _is_group_member(request.user, group):
        return redirect("group_detail", pk=group.pk)
    existing = FriendGroupJoinRequest.objects.filter(group=group, user=request.user).first()

    if request.method == "POST":
        already_pending = bool(existing and existing.status == FriendGroupJoinRequest.STATUS_PENDING)
        if already_pending:
            pass  # already pending — no-op
        elif existing:
            existing.status = FriendGroupJoinRequest.STATUS_PENDING
            existing.decided_at = None
            existing.decided_by = None
            existing.save(update_fields=["status", "decided_at", "decided_by"])
        else:
            existing = FriendGroupJoinRequest.objects.create(group=group, user=request.user)
        _log(request, AuditLog.ACTION_CREATE, existing,
             'Requested to join group "{}"'.format(group.name))
        if not already_pending:
            members = [m.user for m in group.memberships.select_related("user")]
            push.notify(members, "join_request", url=reverse("group_detail", args=[group.pk]))
        messages.success(request, "Request sent — a member of the group needs to approve it.")
        return redirect("group_invite_preview", token=token)

    return render(request, "tracker/group_invite_preview.html", {
        "group": group,
        "existing_request": existing,
    })


def _group_request_decide(request, pk, request_pk, approve):
    group = get_object_or_404(FriendGroup, pk=pk)
    if not _is_group_member(request.user, group):
        return HttpResponseForbidden("Only group members can decide on join requests.")
    join_req = get_object_or_404(
        FriendGroupJoinRequest, pk=request_pk, group=group,
        status=FriendGroupJoinRequest.STATUS_PENDING,
    )
    join_req.status = FriendGroupJoinRequest.STATUS_APPROVED if approve else FriendGroupJoinRequest.STATUS_DENIED
    join_req.decided_at = timezone.now()
    join_req.decided_by = request.user
    join_req.save(update_fields=["status", "decided_at", "decided_by"])
    if approve:
        FriendGroupMembership.objects.get_or_create(group=group, user=join_req.user)
        _log(request, AuditLog.ACTION_UPDATE, group,
             'Approved "{}" to join group "{}"'.format(join_req.user.username, group.name))
        messages.success(request, "{} added to the group.".format(join_req.user.username))
    else:
        _log(request, AuditLog.ACTION_UPDATE, group,
             'Denied "{}" for group "{}"'.format(join_req.user.username, group.name))
        messages.success(request, "Request denied.")
    return redirect("group_detail", pk=group.pk)


@login_required
@require_POST
def group_request_approve(request, pk, request_pk):
    return _group_request_decide(request, pk, request_pk, approve=True)


@login_required
@require_POST
def group_request_deny(request, pk, request_pk):
    return _group_request_decide(request, pk, request_pk, approve=False)


@login_required
@require_POST
def group_invite_regenerate(request, pk):
    group = get_object_or_404(FriendGroup, pk=pk)
    if not _is_group_member(request.user, group):
        return HttpResponseForbidden("Only group members can do that.")
    from ..models import _invite_token
    group.invite_token = _invite_token()
    group.save(update_fields=["invite_token"])
    _log(request, AuditLog.ACTION_UPDATE, group,
         'Regenerated invite link for group "{}"'.format(group.name))
    messages.success(request, "Invite link regenerated — the old link no longer works.")
    return redirect("group_detail", pk=group.pk)


@login_required
@require_POST
def group_leave(request, pk):
    group = get_object_or_404(FriendGroup, pk=pk)
    membership = FriendGroupMembership.objects.filter(group=group, user=request.user).first()
    if not membership:
        return redirect("group_list")
    membership.delete()
    _log(request, AuditLog.ACTION_DELETE, group, 'Left group "{}"'.format(group.name))
    if not group.memberships.exists():
        group.delete()
        messages.success(request, "You left the group. It had no other members, so it was removed.")
    else:
        messages.success(request, "You left the group.")
    return redirect("group_list")
