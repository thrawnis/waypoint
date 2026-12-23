"""Push notification opt-in: subscribe/unsubscribe this device, send a test."""
import json

from django.contrib.auth.decorators import login_required
from django.http import JsonResponse
from django.shortcuts import redirect
from django.urls import reverse
from django.views.decorators.http import require_POST

from .. import push
from ..models import PushSubscription
from ..ratelimit import check_rate


def _json_body(request):
    try:
        return json.loads(request.body or b"{}")
    except ValueError:
        return None


def _device_name(request):
    ua = request.META.get("HTTP_USER_AGENT", "")
    for needle, name in (("iPhone", "iPhone"), ("iPad", "iPad"), ("Android", "Android"),
                         ("Macintosh", "Mac"), ("Windows", "Windows"), ("Linux", "Linux")):
        if needle in ua:
            device = name
            break
    else:
        device = "Device"
    for needle, name in (("Edg/", "Edge"), ("Firefox/", "Firefox"), ("Chrome/", "Chrome"), ("Safari/", "Safari")):
        if needle in ua:
            return "{} · {}".format(device, name)
    return device


@login_required
@require_POST
def push_subscribe(request):
    if not push.enabled():
        return JsonResponse({"error": "Notifications aren't set up on this server."}, status=404)
    if not check_rate(request, "push_sub:{}".format(request.user.pk), 20, 3600):
        return JsonResponse({"error": "Too many requests."}, status=429)
    data = _json_body(request)
    if not isinstance(data, dict):
        return JsonResponse({"error": "Bad request."}, status=400)
    endpoint = str(data.get("endpoint", ""))[:1000]
    keys = data.get("keys") if isinstance(data.get("keys"), dict) else {}
    p256dh, auth = str(keys.get("p256dh", ""))[:200], str(keys.get("auth", ""))[:100]
    if not push.endpoint_allowed(endpoint):
        return JsonResponse({"error": "That push service isn't supported."}, status=400)
    try:
        push.encrypt(b"x", p256dh, auth)   # validates the keys
    except (ValueError, TypeError):
        return JsonResponse({"error": "Bad subscription keys."}, status=400)
    # A device that signs in to another account moves its subscription.
    PushSubscription.objects.update_or_create(
        endpoint=endpoint,
        defaults={"user": request.user, "p256dh": p256dh, "auth": auth, "device": _device_name(request)},
    )
    return JsonResponse({"ok": True, "devices": PushSubscription.objects.filter(user=request.user).count()})


@login_required
@require_POST
def push_unsubscribe(request):
    data = _json_body(request) or {}
    endpoint = str(data.get("endpoint", "")) if isinstance(data, dict) else ""
    deleted, _ = PushSubscription.objects.filter(user=request.user, endpoint=endpoint).delete()
    return JsonResponse({"ok": True, "removed": deleted})


@login_required
@require_POST
def push_test(request):
    if not push.enabled():
        return JsonResponse({"error": "Notifications aren't set up on this server."}, status=404)
    if not check_rate(request, "push_test:{}".format(request.user.pk), 5, 600):
        return JsonResponse({"error": "Too many test notifications. Try again in a few minutes."}, status=429)
    sent = push.send_to_user(request.user, {"title": "Waypoint", "body": push.MESSAGES["test"],
                                            "url": reverse("two_factor_settings"), "tag": "test"})
    return JsonResponse({"ok": bool(sent), "sent": sent})


@login_required
@require_POST
def push_forget_device(request, pk):
    PushSubscription.objects.filter(user=request.user, pk=pk).delete()
    return redirect("two_factor_settings")
