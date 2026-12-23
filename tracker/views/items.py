"""Items/dishes on a waypoint and their reviews (HTMX partials)."""
from decimal import Decimal

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.db.models import Avg, Count, Max
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from ..forms import ItemForm, ItemReviewForm
from .. import push
from ..models import AuditLog, Item, ItemReview, Location
from ..permissions import is_superuser_role

from .common import _first_form_error, _log, _rating_text, _require_reason
from .linked_accounts import linked_account_ids
from .reviews import _behalf_subject


# ── Items (HTMX) ──────────────────────────────────────────────────────────────

def _item_queryset_for_location(location):
    """Items visible for this location — its own, or (if chain-linked, see
    ChainGroup) every item shared across the whole chain group."""
    if location.chain_group_id:
        return Item.objects.filter(location__chain_group_id=location.chain_group_id)
    return Item.objects.filter(location=location)


def _annotated_items(location):
    """Items with avg_rating and review_count annotations, reviews prefetched."""
    return (
        _item_queryset_for_location(location)
        .annotate(
            avg_rating=Avg("reviews__rating"),
            review_count=Count("reviews", distinct=True),
            latest_review=Max("reviews__created_at"),
        )
        .prefetch_related("reviews__user", "reviews__submitted_by")
        .order_by("name")
        .distinct()
    )


def _item_behalf_targets(request, location, items):
    """Per-item {item_pk: [User, ...]} the current user may add a dish review
    for: is a linked account and doesn't already have a review for that item."""
    result = {}
    if not (request.user.is_authenticated and items):
        return result
    fam_ids = linked_account_ids(request.user)
    if not fam_ids:
        return result
    item_pks = [it.pk for it in items]
    already = {}   # item_pk -> set(user_ids who reviewed it)
    for iid, uid in ItemReview.objects.filter(
        item_id__in=item_pks, user_id__in=fam_ids
    ).values_list("item_id", "user_id"):
        already.setdefault(iid, set()).add(uid)
    fam_users = list(User.objects.filter(pk__in=fam_ids).order_by("username"))
    for it in items:
        targets = [u for u in fam_users if u.pk not in already.get(it.pk, set())]
        if targets:
            result[it.pk] = targets
    return result


def _render_items_section(
    request, location,
    item_form=None, show_form=False,
    review_item_pk=None, review_form=None,
    edit_item_pk=None, edit_form=None,
    behalf_edit=None,
):
    # Determine the logged-in user's existing reviews (item_pk → review)
    my_reviews = {}
    if request.user.is_authenticated:
        for rev in ItemReview.objects.filter(
            item__in=_item_queryset_for_location(location), user=request.user
        ).select_related("item"):
            my_reviews[rev.item_id] = rev

    items = list(_annotated_items(location))
    item_behalf_targets = _item_behalf_targets(request, location, items)

    return render(request, "tracker/partials/items_section.html", {
        "location": location,
        "items": items,
        "item_form": item_form or ItemForm(),
        "show_form": show_form,
        "review_item_pk": review_item_pk,
        "review_form": review_form or ItemReviewForm(),
        "my_reviews": my_reviews,
        "item_behalf_targets": item_behalf_targets,
        "linked_ids": linked_account_ids(request.user) if request.user.is_authenticated else set(),
        "behalf_edit": behalf_edit,
        "edit_item_pk": edit_item_pk,
        "edit_form": edit_form,
        # Reviewing an item/dish requires having rated the waypoint overall first.
        "location_rated": (
            request.user.is_authenticated and location.reviews.filter(user=request.user).exists()
        ),
    })


@login_required
def item_add(request, pk):
    location = get_object_or_404(Location, pk=pk)
    if request.method == "POST":
        form = ItemForm(request.POST)
        if form.is_valid():
            name = form.cleaned_data["name"]
            # Chain-linked locations share one item list — reuse a same-named
            # (case-insensitive) item from anywhere in the group instead of
            # creating a duplicate.
            item = _item_queryset_for_location(location).filter(name__iexact=name).first()
            if not item:
                item = form.save(commit=False)
                item.location = location
                item.save()
                _log(request, AuditLog.ACTION_CREATE, item,
                     'Added item "{}" to "{}"'.format(item.name, location.name))
            # Optionally create/update the submitter's initial review — same
            # rule as item_review_upsert: requires having rated the waypoint
            # overall first (the item itself is still added either way).
            initial_rating = request.POST.get("initial_rating", "").strip()
            initial_notes  = request.POST.get("initial_notes", "").strip()
            initial_private_notes = request.POST.get("initial_private_notes", "").strip()
            wants_review = bool(initial_rating or initial_notes)
            if wants_review and not location.reviews.filter(user=request.user).exists():
                messages.error(
                    request,
                    'Item added. Rate "{}" overall before your dish review can be saved.'.format(location.name),
                )
                wants_review = False
            val = None
            if wants_review and initial_rating:
                from decimal import Decimal, InvalidOperation
                try:
                    val = Decimal(initial_rating)
                except InvalidOperation:
                    val = None
                if val is not None and not (Decimal("0.5") <= val <= 5):
                    val = None
            if wants_review and val is None and initial_notes and request.POST.get("no_rating_ok") != "1":
                messages.error(request, "Item added. Your review wasn't saved: choose a star rating, "
                                        "or confirm saving it without one.")
                wants_review = False
            if wants_review and (val is not None or initial_notes):
                rev, _created = ItemReview.objects.update_or_create(
                    item=item, user=request.user,
                    defaults={"rating": val, "notes": initial_notes,
                              "private_notes": initial_private_notes},
                )
                _log(request, AuditLog.ACTION_CREATE, rev,
                     'Reviewed "{}" in "{}": {}'.format(item.name, location.name, _rating_text(val)))
            return _render_items_section(request, location)
        return _render_items_section(request, location, item_form=form, show_form=True)
    show = request.GET.get("show", "1") != "0"
    return _render_items_section(request, location, show_form=show)


@login_required
def item_edit(request, pk, item_pk):
    if not is_superuser_role(request.user):
        return HttpResponseForbidden("Only superusers/admins can edit items.")
    location = get_object_or_404(Location, pk=pk)
    item = get_object_or_404(_item_queryset_for_location(location), pk=item_pk)
    if request.method == "POST":
        old_name = item.name
        form = ItemForm(request.POST, instance=item)
        if form.is_valid():
            form.save()
            if old_name != item.name:
                _log(
                    request, AuditLog.ACTION_UPDATE, item,
                    'Updated item in "{}": name: "{}" -> "{}"'.format(location.name, old_name, item.name),
                )
            return _render_items_section(request, location)
        return _render_items_section(
            request, location, edit_item_pk=item.pk, edit_form=form,
        )

    if request.GET.get("cancel"):
        return _render_items_section(request, location)
    return _render_items_section(
        request, location, edit_item_pk=item.pk, edit_form=ItemForm(instance=item),
    )


@login_required
def item_review_upsert(request, pk, item_pk):
    """Create or update the logged-in user's review for one item."""
    location = get_object_or_404(Location, pk=pk)
    item = get_object_or_404(_item_queryset_for_location(location), pk=item_pk)
    existing = ItemReview.objects.filter(item=item, user=request.user).first()

    # Reviewing an item/dish requires having rated the waypoint overall first
    # (editing an existing item review is still always allowed).
    if not existing and not location.reviews.filter(user=request.user).exists():
        messages.error(
            request, 'Rate "{}" overall before reviewing its items/dishes.'.format(location.name),
        )
        return _render_items_section(request, location)

    if request.method == "POST":
        form = ItemReviewForm(request.POST, instance=existing)
        if form.is_valid():
            review = form.save(commit=False)
            review.item = item
            review.user = request.user
            # Rewritten by its owner, so no longer "on your behalf".
            review.submitted_by = None
            review.subject_seen = True
            review.save()
            action = AuditLog.ACTION_UPDATE if existing else AuditLog.ACTION_CREATE
            _log(request, action, review,
                 '{} review for "{}" in "{}": {}'.format(
                     "Updated" if existing else "Added",
                     item.name, location.name, _rating_text(review.rating)))
            return _render_items_section(request, location)
        return _render_items_section(
            request, location,
            review_item_pk=item_pk, review_form=form,
        )

    # GET — show the review form (or cancel: just render the section without form)
    if request.GET.get("cancel"):
        return _render_items_section(request, location)
    form = ItemReviewForm(instance=existing)
    return _render_items_section(
        request, location,
        review_item_pk=item_pk, review_form=form,
    )


@login_required
@require_POST
def item_review_delete(request, pk, item_pk):
    """Delete the logged-in user's own review (user=request.user — never a
    linked account's, even one added on your behalf)."""
    location = get_object_or_404(Location, pk=pk)
    item = get_object_or_404(_item_queryset_for_location(location), pk=item_pk)
    review = get_object_or_404(ItemReview, item=item, user=request.user)
    reason = _require_reason(request)
    if not reason:
        return HttpResponseBadRequest("A reason is required to delete a review.")
    _log(request, AuditLog.ACTION_DELETE, review,
         'Deleted review for "{}" in "{}" — reason: {}'.format(item.name, location.name, reason))
    review.delete()
    return _render_items_section(request, location)


@login_required
def item_review_on_behalf(request, pk, item_pk):
    """Add or edit a linked account's dish/item review (GET ?subject=<id> opens
    the edit form for their existing one; POST saves). No waypoint review is
    required first. Their private notes are never shown or changed."""
    location = get_object_or_404(Location, pk=pk)
    item = get_object_or_404(_item_queryset_for_location(location), pk=item_pk)
    subject = _behalf_subject(request)
    if subject is None:
        return HttpResponseForbidden("You can only add or edit reviews for your linked accounts.")
    existing = ItemReview.objects.filter(item=item, user=subject).first()

    if request.method != "POST":
        if request.GET.get("cancel") or existing is None:
            return _render_items_section(request, location)
        return _render_items_section(request, location, behalf_edit=existing)

    form = ItemReviewForm({
        "rating": request.POST.get("rating"),
        "notes": request.POST.get("notes", ""),
        "no_rating_ok": request.POST.get("no_rating_ok", ""),
        # Keep whatever they wrote privately; it isn't part of this form.
        "private_notes": existing.private_notes if existing else "",
    }, instance=existing)
    if not form.is_valid():
        messages.error(request, "{}: {}".format(subject.username, _first_form_error(form)))
        return _render_items_section(request, location, behalf_edit=existing)
    review = form.save(commit=False)
    review.item = item
    review.user = subject
    review.submitted_by = request.user
    review.subject_seen = False
    review.save()
    if not existing:
        push.notify([subject], "onbehalf", url=reverse("on_behalf_reviews"))
    _log(request, AuditLog.ACTION_UPDATE if existing else AuditLog.ACTION_CREATE, review,
         '{} review for "{}" in "{}" on behalf of {}: {}'.format(
             "Updated" if existing else "Added", item.name, location.name, subject.username,
             _rating_text(review.rating)))
    messages.success(request, "Dish review {} for {}.".format("updated" if existing else "added", subject.username))
    return _render_items_section(request, location)


@login_required
@require_POST
def item_delete(request, pk, item_pk):
    if not is_superuser_role(request.user):
        return HttpResponseForbidden("Only superusers/admins can delete items.")
    location = get_object_or_404(Location, pk=pk)
    item = get_object_or_404(_item_queryset_for_location(location), pk=item_pk)
    reason = _require_reason(request)
    if not reason:
        return HttpResponseBadRequest("A reason is required to delete an item.")
    _log(
        request,
        AuditLog.ACTION_DELETE,
        item,
        'Deleted item "{}" from "{}" — reason: {}'.format(item.name, location.name, reason),
    )
    item.delete()
    return _render_items_section(request, location)
