"""Waypoint views, split by area (see each module's docstring).

Every name is re-exported here, so URLconfs and other code can keep using
`tracker.views.<name>`."""
from .common import (  # noqa: F401
    _first_form_error,
    _get_ip,
    _location_diff,
    _log,
    _rating_text,
    _require_reason,
    can_delete,
)
from .auth import (  # noqa: F401
    _2FA_MAX_ATTEMPTS,
    _2FA_WINDOW_SECONDS,
    _EMAIL_RESEND_COOLDOWN_SECONDS,
    _EMAIL_VERIFY_MAX_AGE,
    _EMAIL_VERIFY_SALT,
    _LOGIN_MAX_ATTEMPTS,
    _LOGIN_WINDOW_SECONDS,
    _PASSKEY_LOGIN_MAX_ATTEMPTS,
    _PASSKEY_LOGIN_WINDOW_SECONDS,
    _REGISTER_MAX_AGE_DAYS,
    _login_clear,
    _login_record_failure,
    _login_throttle_key,
    _login_throttled,
    _make_admin_if_first,
    _passkey_login_record_failure,
    _passkey_login_throttled,
    _safe_next,
    _send_registration_email,
    _send_verification_email,
    _setup_target_user,
    _totp_qr_data_uri,
    _totp_valid,
    _twofa_record_failure,
    _twofa_throttled,
    _user_credential_descriptors,
    _webauthn_origin,
    _webauthn_rp_id,
    captcha_image,
    login_view,
    logout_view,
    passkey_auth_options,
    passkey_auth_verify,
    passkey_delete,
    passkey_login_options,
    passkey_login_verify,
    passkey_register_options,
    passkey_register_verify,
    register_confirm,
    register_view,
    two_factor_disable,
    two_factor_settings,
    two_factor_setup,
    two_factor_setup_passkey,
    two_factor_setup_totp,
    two_factor_verify,
    verify_email,
    verify_email_confirm,
    verify_email_resend,
)
from .pages import (  # noqa: F401
    PWA_PRECACHE,
    help_page,
    offline,
    robots_txt,
    service_worker,
    terms,
    terms_accept,
    terms_decline,
)
from .locations import (  # noqa: F401
    _OSM_CACHE_TTL,
    _OVERPASS_URL,
    _PRIVATE_PREFIXES,
    _bulk_group_rating_breakdown,
    _group_rating_summary_text,
    _has_activity,
    _merge_chain_group_items,
    _my_groups_with_members,
    _my_private_note_text,
    _round2,
    _save_private_note,
    check_duplicate,
    geoip_view,
    gf_vote,
    location_chain_search,
    location_create,
    location_delete,
    location_detail,
    location_edit,
    location_link,
    location_list,
    location_unlink,
    locations_geojson,
    osm_search,
    private_note_save,
    rate_poi,
)
from .items import (  # noqa: F401
    _annotated_items,
    _item_behalf_targets,
    _item_queryset_for_location,
    _render_items_section,
    item_add,
    item_delete,
    item_edit,
    item_review_delete,
    item_review_on_behalf,
    item_review_upsert,
)
from .photos import (  # noqa: F401
    _render_photos_section,
    photo_add,
    photo_delete,
    photo_rotate,
)
from .reviews import (  # noqa: F401
    _behalf_subject,
    _location_linked_targets,
    _render_location_reviews,
    location_review_delete,
    location_review_on_behalf,
    location_review_upsert,
)
from .collections import (  # noqa: F401
    collection_delete,
    collection_detail,
    collection_edit,
    collection_list,
    collection_toggle,
    collection_toggle_featured,
    collection_toggle_public,
    user_profile,
)
from .groups import (  # noqa: F401
    _group_request_decide,
    _is_group_member,
    group_detail,
    group_invite_preview,
    group_invite_regenerate,
    group_leave,
    group_list,
    group_request_approve,
    group_request_deny,
)
from .linked_accounts import (  # noqa: F401
    _my_connect_token,
    linked_account_connect,
    linked_account_disconnect,
    linked_account_ids,
    linked_account_invite_regenerate,
    linked_accounts,
    on_behalf_reviews,
)
from .data import (  # noqa: F401
    _parse_takeout_features,
    activity_feed,
    export_locations,
    import_locations,
)
from .admin_views import (  # noqa: F401
    admin_dashboard,
    admin_user_toggle_admin,
    admin_user_toggle_superuser,
    admin_users,
    audit_log_view,
    maps_usage,
)
from .account import (  # noqa: F401
    delete_account,
    download_my_data,
    my_data,
)
from .collections import collection_share, collection_shared, collection_unshare  # noqa: F401,E402
from .locations import near_me  # noqa: F401,E402
from .visits import my_visits, visit_add, visit_delete  # noqa: F401,E402

# "Download my data" includes visits.
from .account import _EXTRA_COLLECTORS as _collectors  # noqa: E402
from .visits import export_visits as _export_visits  # noqa: E402
if _export_visits not in _collectors:
    _collectors.append(_export_visits)
from .push_views import push_forget_device, push_subscribe, push_test, push_unsubscribe  # noqa: F401,E402


def _export_push_devices(user):
    return {"notification_devices.json": [
        {"device": d.device, "turned_on": d.created_at.isoformat(),
         "last_delivered": d.last_success_at.isoformat() if d.last_success_at else None}
        for d in user.push_subscriptions.all()]}


if _export_push_devices not in _collectors:
    _collectors.append(_export_push_devices)
