"""Waypoint photos (HTMX partials)."""
from django.contrib.auth.decorators import login_required
from django.http import HttpResponseBadRequest, HttpResponseForbidden
from django.shortcuts import get_object_or_404, render
from django.views.decorators.http import require_POST

from ..forms import PhotoForm
from ..models import AuditLog, Location, Photo

from .common import _log, _require_reason, can_delete


# ── Photos (HTMX) ─────────────────────────────────────────────────────────────

def _render_photos_section(request, location, photo_form=None, show_form=False):
    return render(request, "tracker/partials/photos_section.html", {
        "location": location,
        "photo_form": photo_form or PhotoForm(location=location),
        "show_form": show_form,
    })


@login_required
def photo_add(request, pk):
    location = get_object_or_404(Location, pk=pk)
    if request.method == "POST":
        form = PhotoForm(request.POST, request.FILES, location=location)
        if form.is_valid():
            photo = form.save(commit=False)
            photo.location = location
            photo.uploaded_by = request.user
            photo.save()
            detail = 'Uploaded photo to "{}"'.format(location.name)
            if photo.item:
                detail += ' tagged as "{}"'.format(photo.item.name)
            if photo.caption:
                detail += ' with caption "{}"'.format(photo.caption)
            _log(request, AuditLog.ACTION_CREATE, photo, detail)
            return _render_photos_section(request, location)
        return _render_photos_section(request, location, photo_form=form, show_form=True)
    show = request.GET.get("show", "1") != "0"
    return _render_photos_section(request, location, show_form=show)


@login_required
@require_POST
def photo_delete(request, pk, photo_pk):
    location = get_object_or_404(Location, pk=pk)
    photo = get_object_or_404(Photo, pk=photo_pk, location=location)
    if not can_delete(request.user, photo.uploaded_by):
        return HttpResponseForbidden("Only the uploader, a superuser, or an admin can delete this photo.")
    reason = _require_reason(request)
    if not reason:
        return HttpResponseBadRequest("A reason is required to delete a photo.")
    detail = 'Deleted photo from "{}" — reason: {}'.format(location.name, reason)
    if photo.caption:
        detail += ' (caption: "{}")'.format(photo.caption)
    _log(request, AuditLog.ACTION_DELETE, photo, detail)
    if photo.image and photo.image.storage.exists(photo.image.name):
        photo.image.delete(save=False)
    photo.delete()
    return _render_photos_section(request, location)


@login_required
@require_POST
def photo_rotate(request, pk, photo_pk):
    """Rotate a photo 90° clockwise or counter-clockwise in place."""
    from PIL import Image, UnidentifiedImageError
    location = get_object_or_404(Location, pk=pk)
    photo = get_object_or_404(Photo, pk=photo_pk, location=location)
    # Rotating rewrites the stored file in place — treat it like editing the
    # asset: only the uploader or an elevated role may do it.
    if not can_delete(request.user, photo.uploaded_by):
        return HttpResponseForbidden("Only the uploader, a superuser, or an admin can rotate this photo.")
    direction = request.POST.get("direction", "cw")
    angle = -90 if direction == "cw" else 90  # PIL rotates CCW by default
    try:
        img = Image.open(photo.image.path)
        img.load()   # forces the decode now, inside our DecompressionBomb guard
        # expand=True ensures the canvas grows for portrait/landscape swaps
        rotated = img.rotate(angle, expand=True)
        fmt = img.format or "JPEG"
        if fmt == "JPEG":
            rotated.save(photo.image.path, format=fmt, quality=90)
        else:
            rotated.save(photo.image.path, format=fmt)
        photo.make_thumbnail()
        _log(request, AuditLog.ACTION_UPDATE, photo,
             'Rotated photo {} {}° in "{}"'.format(photo.pk, abs(angle), location.name))
    except (FileNotFoundError, UnidentifiedImageError, Image.DecompressionBombError, OSError):
        pass
    return _render_photos_section(request, location)
