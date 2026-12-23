"""Staff-only pages: admin dashboard, users, Maps usage, audit log."""
from django.utils import timezone
from django.contrib import messages
from django.contrib.auth.decorators import user_passes_test
from django.contrib.auth.models import Group, User
from django.db.models import Exists, OuterRef, Q
from django.shortcuts import get_object_or_404, redirect, render
from django.views.decorators.http import require_POST

from ..models import AuditLog, Location
from ..permissions import SUPERUSER_GROUP_NAME, is_admin

from .common import _log


# ── Admin dashboard ───────────────────────────────────────────────────────────

@user_passes_test(is_admin)
def admin_dashboard(request):
    """Staff-only management view. Admins can edit any waypoint here, including
    Google-sourced POIs whose name/address/pin are locked for regular users."""
    q = request.GET.get("q", "").strip()
    locations = Location.objects.select_related("created_by").order_by("name")
    if q:
        locations = locations.filter(
            Q(name__icontains=q) | Q(address__icontains=q)
            | Q(city__icontains=q) | Q(state__icontains=q)
        )
    return render(request, "tracker/admin_dashboard.html", {
        "locations": locations,
        "q": q,
        "location_count": Location.objects.count(),
        "user_count": User.objects.count(),
        "admin_count": User.objects.filter(is_staff=True).count(),
    })


@user_passes_test(is_admin)
def admin_users(request):
    """Admin-only user list. Admins can promote/demote admins and superusers here."""
    q = request.GET.get("q", "").strip()
    users = User.objects.annotate(
        is_superuser_role=Exists(
            User.groups.through.objects.filter(
                user_id=OuterRef("pk"), group__name=SUPERUSER_GROUP_NAME,
            )
        )
    ).order_by("-is_staff", "username")
    if q:
        users = users.filter(Q(username__icontains=q) | Q(email__icontains=q))
    return render(request, "tracker/admin_users.html", {
        "users": users,
        "q": q,
    })


@user_passes_test(is_admin)
@require_POST
def admin_user_toggle_admin(request, pk):
    target = get_object_or_404(User, pk=pk)

    if target.pk == request.user.pk:
        messages.error(request, "You can't change your own admin status.")
        return redirect("admin_users")

    if target.is_staff:
        # Guard against locking everyone out of the admin area.
        if User.objects.filter(is_staff=True).exclude(pk=target.pk).count() == 0:
            messages.error(request, "Can't remove the last remaining admin.")
            return redirect("admin_users")
        target.is_staff = False
        target.is_superuser = False
        target.save(update_fields=["is_staff", "is_superuser"])
        _log(request, AuditLog.ACTION_UPDATE, target,
             'Removed admin status from "{}"'.format(target.username))
        messages.success(request, "{} is no longer an admin.".format(target.username))
    else:
        target.is_staff = True
        target.is_superuser = True
        target.save(update_fields=["is_staff", "is_superuser"])
        _log(request, AuditLog.ACTION_UPDATE, target,
             'Made "{}" an admin'.format(target.username))
        messages.success(request, "{} is now an admin.".format(target.username))

    return redirect("admin_users")


@user_passes_test(is_admin)
@require_POST
def admin_user_toggle_superuser(request, pk):
    """Superuser is a plain auth Group membership — it grants content-editing
    abilities only, never Django admin site or infrastructure access."""
    target = get_object_or_404(User, pk=pk)
    group, _ = Group.objects.get_or_create(name=SUPERUSER_GROUP_NAME)

    if target.groups.filter(pk=group.pk).exists():
        target.groups.remove(group)
        _log(request, AuditLog.ACTION_UPDATE, target,
             'Removed superuser role from "{}"'.format(target.username))
        messages.success(request, "{} is no longer a superuser.".format(target.username))
    else:
        target.groups.add(group)
        _log(request, AuditLog.ACTION_UPDATE, target,
             'Made "{}" a superuser'.format(target.username))
        messages.success(request, "{} is now a superuser.".format(target.username))

    return redirect("admin_users")


# ── Admin: Google Maps usage & cost ───────────────────────────────────────────

@user_passes_test(is_admin)
def maps_usage(request):
    from .. import gcp_usage

    if request.GET.get("refresh"):
        gcp_usage.clear_cache()
        return redirect("maps_usage")

    now = timezone.now()
    return render(request, "tracker/maps_usage.html", {
        "usage_configured": gcp_usage.usage_configured(),
        "cost_configured": gcp_usage.cost_configured(),
        "project_id": gcp_usage.project_id(),
        "billing_table": gcp_usage.billing_table(),
        "usage": gcp_usage.get_usage() if gcp_usage.usage_configured() else None,
        "cost": gcp_usage.get_cost() if gcp_usage.cost_configured() else None,
        "month_label": now.strftime("%B %Y"),
    })


# ── Admin audit log ───────────────────────────────────────────────────────────

@user_passes_test(is_admin)
def audit_log_view(request):
    logs = AuditLog.objects.select_related("user").all()
    q = request.GET.get("q", "").strip()
    action = request.GET.get("action", "")
    model = request.GET.get("model", "")
    if q:
        logs = logs.filter(
            Q(object_repr__icontains=q) | Q(detail__icontains=q) | Q(user__username__icontains=q)
        )
    if action:
        logs = logs.filter(action=action)
    if model:
        logs = logs.filter(model_name=model)
    model_names = (
        AuditLog.objects.values_list("model_name", flat=True).distinct().order_by("model_name")
    )
    return render(request, "tracker/audit_log.html", {
        "logs": logs[:500],
        "q": q,
        "action": action,
        "model": model,
        "action_choices": AuditLog.ACTION_CHOICES,
        "model_names": model_names,
    })
