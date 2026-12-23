"""Import/export of waypoints and the activity feed."""
import json

from django.contrib import messages
from django.contrib.auth.decorators import login_required
from django.db.models import Avg
from django.http import HttpResponse, JsonResponse
from django.shortcuts import render

from ..forms import TakeoutImportForm
from ..models import AuditLog, Location
from ..ratelimit import ratelimit

from .common import _log


# ── Export ────────────────────────────────────────────────────────────────────

@login_required
@ratelimit("export", 10, 3600)
def export_locations(request):
    """Download all waypoints as CSV, GeoJSON, or KML."""
    from django.http import HttpResponse
    import csv
    from xml.sax.saxutils import escape as xml_escape

    fmt = request.GET.get("format", "csv").lower()
    qs = Location.objects.annotate(user_avg_rating=Avg("reviews__rating")).order_by("name")

    if fmt == "geojson":
        features = []
        for loc in qs:
            if not loc.has_coords():
                continue
            features.append({
                "type": "Feature",
                "geometry": {"type": "Point",
                             "coordinates": [float(loc.longitude), float(loc.latitude)]},
                "properties": {
                    "name": loc.name,
                    "address": loc.address, "city": loc.city, "state": loc.state,
                    "gluten_free": loc.gluten_free, "dietary_notes": loc.dietary_notes,
                    "rating": float(loc.user_avg_rating or loc.overall_rating or 0) or None,
                    "public_notes": loc.public_notes,
                },
            })
        resp = JsonResponse({"type": "FeatureCollection", "features": features},
                            json_dumps_params={"indent": 2})
        resp["Content-Disposition"] = 'attachment; filename="waypoints.geojson"'
        return resp

    if fmt == "kml":
        placemarks = []
        for loc in qs:
            if not loc.has_coords():
                continue
            desc_parts = [p for p in [
                loc.address,
                f"GF: {loc.get_gluten_free_display()}" if loc.gluten_free else "",
                loc.public_notes,
            ] if p]
            placemarks.append(
                "<Placemark><name>{}</name><description>{}</description>"
                "<Point><coordinates>{},{},0</coordinates></Point></Placemark>".format(
                    xml_escape(loc.name),
                    xml_escape("\n".join(desc_parts)),
                    loc.longitude, loc.latitude,
                )
            )
        kml = (
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<kml xmlns="http://www.opengis.net/kml/2.2"><Document>'
            '<name>Waypoints</name>{}</Document></kml>'.format("".join(placemarks))
        )
        resp = HttpResponse(kml, content_type="application/vnd.google-earth.kml+xml")
        resp["Content-Disposition"] = 'attachment; filename="waypoints.kml"'
        return resp

    # Default: CSV
    def _csv_safe(value):
        # Neutralise spreadsheet formula injection: a cell that a user made
        # start with =, +, -, @ (or tab/CR) can execute in Excel/Sheets.
        s = "" if value is None else str(value)
        if s and s[0] in ("=", "+", "-", "@", "\t", "\r"):
            return "'" + s
        return s

    resp = HttpResponse(content_type="text/csv")
    resp["Content-Disposition"] = 'attachment; filename="waypoints.csv"'
    writer = csv.writer(resp)
    writer.writerow([
        "name", "address", "city", "state",
        "latitude", "longitude",
        "gluten_free", "dietary_notes", "rating", "public_notes",
    ])
    for loc in qs:
        writer.writerow([_csv_safe(v) for v in [
            loc.name, loc.address, loc.city, loc.state,
            loc.latitude or "", loc.longitude or "",
            loc.gluten_free, loc.dietary_notes,
            loc.user_avg_rating or loc.overall_rating or "", loc.public_notes,
        ]])
    return resp


# ── Import (Google Takeout / GeoJSON) ─────────────────────────────────────────

def _parse_takeout_features(data):
    """
    Yield dicts of location fields from either a Google Takeout Saved Places
    JSON or a generic GeoJSON FeatureCollection.
    """
    for feat in data.get("features", []):
        geom = feat.get("geometry") or {}
        props = feat.get("properties") or {}
        coords = geom.get("coordinates") or [None, None]
        lng, lat = (coords + [None, None])[:2]

        # Google Takeout nests details under properties.location
        g_loc = props.get("location") or {}
        name = (
            g_loc.get("name")
            or props.get("name")
            or props.get("Title")
            or props.get("title")
            or ""
        ).strip()
        if not name:
            continue

        address = g_loc.get("address") or props.get("address") or ""
        yield {
            "name": name[:255],
            "address": address,
            "latitude": lat,
            "longitude": lng,
        }


@login_required
def import_locations(request):
    """Upload Google Takeout Saved Places JSON (or GeoJSON) to bulk-create waypoints."""
    form = TakeoutImportForm(request.POST or None, request.FILES or None)
    result = None
    if request.method == "POST" and form.is_valid():
        upload = form.cleaned_data["file"]
        data = None
        # Cap the upload so a huge file can't exhaust memory, and catch the
        # RecursionError/MemoryError a deeply-nested payload can raise (neither
        # is a ValueError, so they'd otherwise 500 the worker).
        MAX_IMPORT_BYTES = 10 * 1024 * 1024   # 10 MB
        if upload.size and upload.size > MAX_IMPORT_BYTES:
            form.add_error("file", "File is too large (max 10 MB).")
        else:
            try:
                data = json.loads(upload.read().decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                form.add_error("file", "Not a valid JSON file.")
            except (RecursionError, MemoryError):
                form.add_error("file", "That file is too large or too deeply nested to import.")

        if data is not None:
            created, skipped = 0, 0
            for fields in _parse_takeout_features(data):
                # Skip exact name duplicates (case-insensitive)
                if Location.objects.filter(name__iexact=fields["name"]).exists():
                    skipped += 1
                    continue
                loc = Location.objects.create(
                    created_by=request.user, **fields,
                )
                _log(request, AuditLog.ACTION_CREATE, loc,
                     'Imported "{}" from file upload'.format(loc.name))
                created += 1
            result = {"created": created, "skipped": skipped}
            if created:
                messages.success(
                    request,
                    "Imported {} waypoint{} ({} duplicate{} skipped).".format(
                        created, "s" if created != 1 else "",
                        skipped, "s" if skipped != 1 else ""),
                )
            else:
                messages.info(request, "No new waypoints found in that file.")
    return render(request, "tracker/import_export.html", {
        "form": form,
        "result": result,
    })


# ── Activity feed ─────────────────────────────────────────────────────────────

@login_required
def activity_feed(request):
    """The current user's own recent adds/updates/deletes."""
    logs = (
        AuditLog.objects
        .select_related("user")
        .filter(user=request.user)
        .filter(model_name__in=[
            "Location", "LocationReview", "ItemReview", "Item", "Photo",
        ])
        # Belt-and-suspenders for any older no-op update rows.
        .exclude(action=AuditLog.ACTION_UPDATE, detail__icontains="no changes")
        .order_by("-timestamp")[:100]
    )
    return render(request, "tracker/activity_feed.html", {"logs": logs})
