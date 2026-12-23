"""Waypoint reviews, including reviews added on someone's behalf (HTMX partials)."""
from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.contrib.auth.models import User
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.views.decorators.http import require_POST

from ..forms import LocationReviewForm
from .. import push
from ..models import AuditLog, Location, LocationReview

from .common import _first_form_error, _log, _rating_text, _require_reason
from .linked_accounts import linked_account_ids


# ── Location reviews (HTMX) ───────────────────────────────────────────────────

def _location_linked_targets(request, location):
    """Linked accounts the current user may add a review for HERE — i.e. is
    connected to, minus anyone who already has a review for this location
    (adding is allowed, editing another member's review is not)."""
    if not request.user.is_authenticated:
        return []
    fam_ids = linked_account_ids(request.user)
    if not fam_ids:
        return []
    reviewed = set(location.reviews.filter(user_id__in=fam_ids).values_list("user_id", flat=True))
    return list(User.objects.filter(pk__in=[i for i in fam_ids if i not in reviewed]).order_by("username"))


def _render_location_reviews(request, location, review_form=None, show_form=False, behalf_edit=None):
    my_review = location.reviews.filter(user=request.user).first() \
        if request.user.is_authenticated else None
    return render(request, "tracker/partials/location_reviews.html", {
        "location": location,
        "my_review": my_review,
        "review_form": review_form or LocationReviewForm(instance=my_review),
        "show_form": show_form,
        "linked_targets": _location_linked_targets(request, location),
        "linked_ids": linked_account_ids(request.user) if request.user.is_authenticated else set(),
        "behalf_edit": behalf_edit,
        # This view is only ever hit via HTMX, so it's safe to always include
        # the out-of-band header-badge swap (see template comment).
        "oob": True,
    })


@login_required
def location_review_upsert(request, pk):
    """Create or update the logged-in user's overall review for a location."""
    location = get_object_or_404(Location, pk=pk)
    existing = LocationReview.objects.filter(location=location, user=request.user).first()

    if request.method == "POST":
        form = LocationReviewForm(request.POST, instance=existing)
        if form.is_valid():
            review = form.save(commit=False)
            review.location = location
            review.user = request.user
            # Rewritten by its owner, so no longer "on your behalf".
            review.submitted_by = None
            review.subject_seen = True
            review.save()
            action = AuditLog.ACTION_UPDATE if existing else AuditLog.ACTION_CREATE
            _log(request, action, review,
                 '{} review for "{}": {}'.format(
                     "Updated" if existing else "Added", location.name, _rating_text(review.rating)))
            return _render_location_reviews(request, location)
        return _render_location_reviews(request, location, review_form=form, show_form=True)

    if request.GET.get("cancel"):
        return _render_location_reviews(request, location)
    return _render_location_reviews(request, location, show_form=True)


@login_required
@require_POST
def location_review_delete(request, pk):
    location = get_object_or_404(Location, pk=pk)
    # user=request.user ensures you can only delete your OWN review — never a
    # linked account's, even one they added on your behalf belongs to you.
    review = get_object_or_404(LocationReview, location=location, user=request.user)
    reason = _require_reason(request)
    if not reason:
        return HttpResponseBadRequest("A reason is required to delete a review.")
    _log(request, AuditLog.ACTION_DELETE, review,
         'Deleted review for "{}" — reason: {}'.format(location.name, reason))
    review.delete()
    return _render_location_reviews(request, location)


def _behalf_subject(request):
    """The linked account named by ?subject= / POST subject, or None if it
    isn't one of the current user's direct links."""
    raw = request.POST.get("subject") if request.method == "POST" else request.GET.get("subject")
    try:
        subject_id = int(raw or 0)
    except (TypeError, ValueError):
        return None
    if subject_id not in linked_account_ids(request.user):
        return None
    return User.objects.filter(pk=subject_id).first()


@login_required
def location_review_on_behalf(request, pk):
    """Add or edit a linked account's waypoint review. GET ?subject=<id> opens
    the edit form for their existing review; POST saves it. You never need a
    review of your own here first. Deleting stays with the review's owner."""
    location = get_object_or_404(Location, pk=pk)
    subject = _behalf_subject(request)
    if subject is None:
        return HttpResponseForbidden("You can only add or edit reviews for your linked accounts.")
    existing = LocationReview.objects.filter(location=location, user=subject).first()

    if request.method != "POST":
        if request.GET.get("cancel") or existing is None:
            return _render_location_reviews(request, location)
        return _render_location_reviews(request, location, behalf_edit=existing)

    form = LocationReviewForm(request.POST, instance=existing)
    if not form.is_valid():
        messages.error(request, "{}: {}".format(subject.username, _first_form_error(form)))
        return _render_location_reviews(request, location, behalf_edit=existing)
    review = form.save(commit=False)
    review.location = location
    review.user = subject
    review.submitted_by = request.user
    review.subject_seen = False       # surfaced to the subject on their next login
    review.save()
    if not existing:
        push.notify([subject], "onbehalf", url=reverse("on_behalf_reviews"))
    _log(request, AuditLog.ACTION_UPDATE if existing else AuditLog.ACTION_CREATE, review,
         '{} review for "{}" on behalf of {}: {}'.format(
             "Updated" if existing else "Added", location.name, subject.username, _rating_text(review.rating)))
    messages.success(request, "Review {} for {}.".format("updated" if existing else "added", subject.username))
    return _render_location_reviews(request, location)
