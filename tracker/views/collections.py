"""Collections and public user profiles."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db.models import Avg, Count
from django.http import HttpResponseForbidden
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from ..forms import CollectionEditForm, CollectionForm
from ..models import AuditLog, Collection, Location
from ..permissions import is_superuser_role

from .common import _log


# ── Collections ───────────────────────────────────────────────────────────────
# Collections are private to their owner by default (only the owner can see,
# edit, or delete their own collections list here) — an owner can flip a
# collection's is_public flag to surface it, read-only, on their profile page.

@login_required
def collection_list(request):
    collections = (
        Collection.objects
        .filter(created_by=request.user)
        .prefetch_related("locations")
        .annotate(loc_count=Count("locations"))
    )
    form = CollectionForm(request.POST or None)
    if request.method == "POST" and form.is_valid():
        coll = form.save(commit=False)
        coll.created_by = request.user
        if Collection.objects.filter(created_by=request.user, name=coll.name).exists():
            form.add_error("name", "You already have a collection with this name.")
        else:
            coll.save()
            _log(request, AuditLog.ACTION_CREATE, coll,
                 'Created collection "{}"'.format(coll.name))
            messages.success(request, 'Collection "{}" created.'.format(coll.name))
            return redirect("collection_list")
    return render(request, "tracker/collection_list.html", {
        "collections": collections,
        "form": form,
    })


@login_required
def collection_edit(request, pk):
    """Rename/redescribe a collection. Owner, superuser, or admin — matches
    the same override pattern used for waypoints (can_edit_location)."""
    coll = get_object_or_404(Collection, pk=pk)
    if not (coll.created_by_id == request.user.pk or is_superuser_role(request.user)):
        return HttpResponseForbidden("Only the owner, a superuser, or an admin can edit this collection.")
    if request.method == "POST":
        form = CollectionEditForm(request.POST, instance=coll)
        if form.is_valid():
            name = form.cleaned_data["name"]
            # Uniqueness is per-owner (see Collection.unique_together) — check
            # against the OWNER's other collections, not the editor's, since a
            # superuser editing someone else's collection isn't the owner.
            if Collection.objects.filter(created_by_id=coll.created_by_id, name=name).exclude(pk=coll.pk).exists():
                form.add_error("name", "A collection with that name already exists.")
            else:
                old_name = coll.name
                form.save()
                _log(request, AuditLog.ACTION_UPDATE, coll,
                     'Renamed collection "{}" to "{}"'.format(old_name, coll.name)
                     if old_name != coll.name else 'Updated collection "{}"'.format(coll.name))
                messages.success(request, 'Collection "{}" updated.'.format(coll.name))
                return redirect("collection_list")
        messages.error(request, form.errors.get("name", ["Couldn't save — check the form."])[0])
    return redirect("collection_list")


@login_required
@require_POST
def collection_delete(request, pk):
    coll = get_object_or_404(Collection, pk=pk, created_by=request.user)
    reason = (request.POST.get("reason") or "").strip()
    if not reason:
        messages.error(request, "Please provide a reason for deleting this collection.")
        return redirect("collection_list")
    _log(request, AuditLog.ACTION_DELETE, coll,
         'Deleted collection "{}" — reason: {}'.format(coll.name, reason))
    coll.delete()
    messages.success(request, "Collection deleted.")
    return redirect("collection_list")


@login_required
@require_POST
def collection_toggle_public(request, pk):
    coll = get_object_or_404(Collection, pk=pk, created_by=request.user)
    coll.is_public = not coll.is_public
    coll.save(update_fields=["is_public"])
    _log(request, AuditLog.ACTION_UPDATE, coll,
         'Made collection "{}" {}'.format(coll.name, "public" if coll.is_public else "private"))
    messages.success(request, 'Collection "{}" is now {}.'.format(
        coll.name, "public" if coll.is_public else "private"))
    return redirect("collection_list")


@login_required
@require_POST
def collection_toggle_featured(request, pk):
    """Superuser/admin only: feature/unfeature a PUBLIC collection. Featuring
    is independent of ownership — any superuser/admin can feature any public
    collection, not just their own."""
    if not is_superuser_role(request.user):
        return HttpResponseForbidden("Only superusers/admins can feature a collection.")
    coll = get_object_or_404(Collection, pk=pk, is_public=True)
    coll.is_featured = not coll.is_featured
    coll.save(update_fields=["is_featured"])
    _log(request, AuditLog.ACTION_UPDATE, coll,
         '{} collection "{}"'.format("Featured" if coll.is_featured else "Unfeatured", coll.name))
    messages.success(request, 'Collection "{}" is now {}.'.format(
        coll.name, "featured" if coll.is_featured else "unfeatured"))
    return redirect("collection_list")


@login_required
def collection_detail(request, pk):
    """Read-only view of a collection's waypoints, reachable by anyone once
    it's public — most commonly via the "Featured in" link superuser/admins
    surface on each member waypoint's own detail page."""
    coll = get_object_or_404(Collection.objects.select_related("created_by"), pk=pk)
    if not (coll.is_public or coll.created_by_id == request.user.pk):
        return HttpResponseForbidden("This collection is private.")
    locations = (
        coll.locations
        .annotate(user_avg_rating=Avg("reviews__rating"))
        .order_by("name")
    )
    return render(request, "tracker/collection_detail.html", {
        "collection": coll,
        "locations": locations,
    })


@login_required
@require_POST
def collection_toggle(request, pk, loc_pk):
    """Add/remove a location to/from one of the current user's own collections
    (HTMX, from the location detail page). Only the owner may edit it."""
    coll = get_object_or_404(Collection, pk=pk, created_by=request.user)
    location = get_object_or_404(Location, pk=loc_pk)
    if coll.locations.filter(pk=location.pk).exists():
        coll.locations.remove(location)
        detail = 'Removed "{}" from collection "{}"'.format(location.name, coll.name)
    else:
        coll.locations.add(location)
        detail = 'Added "{}" to collection "{}"'.format(location.name, coll.name)
    _log(request, AuditLog.ACTION_UPDATE, coll, detail)
    return render(request, "tracker/partials/collections_widget.html", {
        "location": location,
        "all_collections": Collection.objects.filter(created_by=request.user),
    })


@login_required
def user_profile(request, username):
    """A user's public profile: username, join year, and their public
    collections (alphabetical), each listing its waypoints alphabetically."""
    profile_user = get_object_or_404(User, username__iexact=username)
    collections = (
        Collection.objects
        .filter(created_by=profile_user, is_public=True)
        .prefetch_related("locations")
    )
    return render(request, "tracker/user_profile.html", {
        "profile_user": profile_user,
        "collections": collections,
    })
