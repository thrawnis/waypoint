"""Visit history: the days you went to places. Private to you."""
from datetime import date, timedelta
from itertools import groupby

from django.contrib.auth.decorators import login_required
from django.db.models import Count, Max
from django.http import HttpResponseBadRequest
from django.shortcuts import get_object_or_404, render
from django.urls import reverse
from django.utils import timezone
from django.views.decorators.http import require_POST

from ..models import Location, Visit

RECENT_ON_PLACE = 5


def _place_visits_context(user, location):
    qs = Visit.objects.filter(user=user, location=location)
    return {
        "location": location,
        "my_visits": list(qs[:RECENT_ON_PLACE]),
        "my_visit_count": qs.count(),
        "today": timezone.localdate().isoformat(),
    }


def _parse_visit_date(raw):
    """A visit date from the form: not in the future (a day's grace for time
    zones), not absurdly old. None if invalid."""
    try:
        d = date.fromisoformat((raw or "").strip())
    except ValueError:
        return None
    if d > timezone.localdate() + timedelta(days=1) or d.year < 1900:
        return None
    return d


def _render_place_visits(request, location, error=""):
    ctx = _place_visits_context(request.user, location)
    ctx["visit_error"] = error
    return render(request, "tracker/partials/visits.html", ctx)


@login_required
@require_POST
def visit_add(request, pk):
    location = get_object_or_404(Location, pk=pk)
    raw = request.POST.get("visited_on") or timezone.localdate().isoformat()
    visited_on = _parse_visit_date(raw)
    if visited_on is None:
        return _render_place_visits(request, location, "Pick a date that isn't in the future.")
    Visit.objects.create(user=request.user, location=location, visited_on=visited_on,
                         note=(request.POST.get("note") or "").strip()[:280])
    return _render_place_visits(request, location)


@login_required
@require_POST
def visit_delete(request, pk, visit_pk):
    location = get_object_or_404(Location, pk=pk)
    # Only ever your own: someone else's visit id is simply "not found".
    get_object_or_404(Visit, pk=visit_pk, location=location, user=request.user).delete()
    if request.POST.get("from") == "history":
        return my_visits(request)
    return _render_place_visits(request, location)


@login_required
def my_visits(request):
    visits = list(Visit.objects.filter(user=request.user).select_related("location"))
    per_place = (Visit.objects.filter(user=request.user)
                 .values("location_id").annotate(n=Count("id"), last=Max("visited_on")))
    stats = {row["location_id"]: row for row in per_place}
    places = []
    for loc in Location.objects.filter(pk__in=stats).exclude(latitude=None).exclude(longitude=None):
        row = stats[loc.pk]
        places.append({"id": loc.pk, "name": loc.name, "lat": float(loc.latitude), "lng": float(loc.longitude),
                       "count": row["n"], "last": row["last"].isoformat(),
                       "url": reverse("location_detail", args=[loc.pk])})
    months = [(month, list(items)) for month, items in
              groupby(visits, key=lambda v: v.visited_on.replace(day=1))]
    this_year = timezone.localdate().year
    return render(request, "tracker/my_visits.html", {
        "months": months,
        "places": places,
        "total": len(visits),
        "place_count": len(stats),
        "this_year": sum(1 for v in visits if v.visited_on.year == this_year),
        "year": this_year,
    })


def export_visits(user):
    """Visits for "Download my data"."""
    return {"visits.json": [{
        "place": v.location.name, "place_id": v.location_id, "date": v.visited_on.isoformat(),
        "note": v.note,
    } for v in Visit.objects.filter(user=user).select_related("location")]}
