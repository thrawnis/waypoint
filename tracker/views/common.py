"""Helpers shared by every view module: roles, audit logging, form helpers."""
from ..models import AuditLog
from ..permissions import is_superuser_role
from ..ratelimit import get_client_ip


# ── Roles ─────────────────────────────────────────────────────────────────────
# is_admin / is_superuser_role live in tracker/permissions.py (shared with
# templates via the is_superuser_role filter). is_admin gates Django/site-
# infrastructure access; is_superuser_role gates content editing/deleting and
# is a strict superset-safe check (admins pass it too).

def can_delete(user, owner):
    """Destructive actions are allowed for superusers/admins and the original creator."""
    return is_superuser_role(user) or (owner is not None and owner == user)


# ── Audit helpers ─────────────────────────────────────────────────────────────

def _get_ip(request):
    # Single source of truth: the trusted-proxy-aware resolver in ratelimit,
    # which (unlike the old code) never trusts the spoofable X-Forwarded-For.
    return get_client_ip(request)


def _log(request, action, obj, detail=""):
    AuditLog.objects.create(
        user=request.user if request.user.is_authenticated else None,
        action=action,
        model_name=type(obj).__name__,
        object_id=obj.pk,
        object_repr=str(obj)[:255],
        detail=detail,
        ip_address=_get_ip(request),
    )


def _rating_text(rating):
    return "{}/5".format(rating) if rating is not None else "written review, no star rating"


def _first_form_error(form):
    for errors in form.errors.values():
        if errors:
            return errors[0]
    return "Please check the review."


def _require_reason(request):
    """Deletes must include a non-empty 'reason', recorded in the audit log
    (the UI always supplies one via a prompt/textarea). Returns the trimmed
    reason, or None if missing/blank."""
    reason = (request.POST.get("reason") or "").strip()
    return reason or None


def _location_diff(old, new_data):
    field_labels = {
        "name": "Name",
        "address": "Address",
        "city": "City",
        "state": "State",
        "latitude": "Latitude",
        "longitude": "Longitude",
        "gluten_free": "Gluten-free",
        "dietary_notes": "Dietary notes",
        "public_notes": "Public notes",
    }
    parts = []
    for field, label in field_labels.items():
        old_val = str(getattr(old, field) or "")
        new_val = str(new_data.get(field) or "")
        if old_val != new_val:
            parts.append('{}: "{}" -> "{}"'.format(label, old_val, new_val))
    return "; ".join(parts) if parts else "No changes detected"
