from django.contrib import admin
from django.urls import path, include
from django.conf import settings
from django.conf.urls.static import static

from tracker import oidc as tracker_oidc
from tracker import views as tracker_views

urlpatterns = [
    path("robots.txt", tracker_views.robots_txt, name="robots_txt"),
    path("sw.js", tracker_views.service_worker, name="service_worker"),
    path("offline/", tracker_views.offline, name="offline"),
    path("admin/", admin.site.urls),
    path("accounts/login/", tracker_views.login_view, name="login"),
    path("accounts/logout/", tracker_views.logout_view, name="logout"),
    path("accounts/register/", tracker_views.register_view, name="register"),
    path("accounts/register/captcha/", tracker_views.captcha_image, name="captcha_image"),
    path("accounts/oidc/login/", tracker_oidc.oidc_login, name="oidc_login"),
    path("accounts/oidc/callback/", tracker_oidc.oidc_callback, name="oidc_callback"),
    path("accounts/oidc/welcome/", tracker_oidc.oidc_welcome, name="oidc_welcome"),
    path("accounts/oidc/link/", tracker_oidc.oidc_link, name="oidc_link"),
    path("accounts/oidc/connect/", tracker_oidc.oidc_connect, name="oidc_connect"),
    path("accounts/oidc/disconnect/", tracker_oidc.oidc_disconnect, name="oidc_disconnect"),
    path("", include("tracker.urls")),
] + static(settings.MEDIA_URL, document_root=settings.MEDIA_ROOT)
