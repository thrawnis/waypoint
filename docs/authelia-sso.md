# Single sign-on with Authelia (OpenID Connect)

Waypoint can let people sign in with their Authelia account. It uses standard
OpenID Connect (Authorization Code flow with PKCE), so other OIDC providers
(Keycloak, Authentik, Pocket ID…) should work the same way, but Authelia is
what it's built and tested against. Password and passkey sign-in keep working
unless you turn them off.

## 1. Authelia: register Waypoint as a client

Generate a client secret. Authelia stores only its hash; Waypoint gets the
plain value:

```bash
docker run --rm authelia/authelia:latest authelia crypto hash generate pbkdf2 --variant sha512 --random --random.length 72 --random.charset rfc3986
```

It prints a **Random Password** (goes into Waypoint's `.env`) and a
**Digest** (goes into Authelia's config). Then add a client to Authelia's
`configuration.yml` (Authelia 4.38+ syntax; `identity_providers.oidc` must
already have its `hmac_secret` and `jwks` set up, per Authelia's docs):

```yaml
identity_providers:
  oidc:
    clients:
      - client_id: 'waypoint'
        client_name: 'Waypoint'
        client_secret: '$pbkdf2-sha512$310000$...'   # the Digest from above
        public: false
        authorization_policy: 'two_factor'
        require_pkce: true
        pkce_challenge_method: 'S256'
        redirect_uris:
          - 'https://waypoint.example.com/accounts/oidc/callback/'
        scopes: ['openid', 'profile', 'email', 'groups']
        response_types: ['code']
        grant_types: ['authorization_code']
        token_endpoint_auth_method: 'client_secret_basic'
        userinfo_signed_response_alg: 'none'
        consent_mode: 'implicit'
```

- The redirect URI must match exactly, including the trailing slash.
- `two_factor` makes Authelia ask for its second factor; Waypoint then doesn't
  ask again (see `OIDC_TRUST_PROVIDER_MFA`).
- Restart Authelia.

## 2. Waypoint: settings in `.env`

Required (single sign-on is off unless all three are set):

```env
OIDC_ISSUER=https://auth.example.com
OIDC_CLIENT_ID=waypoint
OIDC_CLIENT_SECRET=the-random-password-from-step-1
```

`OIDC_ISSUER` is Authelia's own URL (where `/.well-known/openid-configuration`
lives). Then run `./rebuild.sh`. The sign-in page shows an **SSO** button.

Optional:

| Setting | Default | What it does |
| --- | --- | --- |
| `OIDC_PROVIDER_NAME` | `Authelia` | Name on the buttons. |
| `OIDC_AUTO_CREATE_USERS` | `False` | `True`: people signing in with Authelia for the first time may choose to create a Waypoint account. `False`: they can only link an existing one. With `OIDC_DISABLE_LOCAL_LOGIN=True`, set this to `True` or nobody new can get in. |
| `OIDC_LINK_BY_EMAIL` | `False` | `True`: a first-time Authelia login with a **verified** email that matches exactly one existing account signs into that account. Leave off unless you trust every email in Authelia. |
| `OIDC_ALLOWED_GROUPS` | (anyone) | Comma-separated Authelia groups; only their members may sign in with Authelia. |
| `OIDC_ADMIN_GROUP` | (unset) | Members of this Authelia group become Waypoint admins, and leaving it removes admin rights, at their next sign-in. Unset: admin rights are managed in Waypoint only. |
| `OIDC_TRUST_PROVIDER_MFA` | `True` | When Authelia reports multi-factor sign-in (`amr` claim), Waypoint skips its own 2FA step and counts it for the admin 2FA requirement. |
| `OIDC_DISABLE_LOCAL_LOGIN` | `False` | `True`: Authelia only. Hides the password form, passkey sign-in and registration. If Authelia is down, nobody can sign in (Django admin at `/admin/` uses Waypoint's sign-in too); to get back in, set it to `False` and run `./rebuild.sh`. |
| `OIDC_LOGOUT_FROM_PROVIDER` | `False` | `True`: signing out of Waypoint also signs you out of Authelia (only if Authelia advertises an `end_session_endpoint`). |
| `OIDC_SCOPES` | `openid profile email groups` | Scopes requested. |
| `OIDC_USERNAME_CLAIM` / `OIDC_GROUPS_CLAIM` | `preferred_username` / `groups` | Claim names. |
| `OIDC_REDIRECT_URI` | `https://<host>/accounts/oidc/callback/` | Override only if the URL Waypoint sees isn't the public one. |
| `OIDC_TOKEN_AUTH_METHOD` | `client_secret_basic` | Or `client_secret_post` (must match Authelia's `token_endpoint_auth_method`). |
| `OIDC_TIMEOUT` | `10` | Seconds to wait for Authelia. |

The Waypoint container must be able to reach `OIDC_ISSUER` itself (it calls
Authelia's token, keys and userinfo endpoints directly). If Authelia uses a
private CA, mount it and set `REQUESTS_CA_BUNDLE` to its path.

HTTPS: set `HTTPS_ENABLED=True` (as for passkeys) so the redirect URI is
`https://…`.

## How accounts are matched

- An Authelia login is tied to one Waypoint account by Authelia's permanent
  subject ID, not by username or email.
- An Authelia login Waypoint doesn't know yet never creates or links an account
  by itself. Waypoint asks, and the choice expires after 15 minutes:
  - **Link an existing account**: log in with your Waypoint password or passkey,
    then confirm. From then on either way works.
  - **Create a new account**, only if `OIDC_AUTO_CREATE_USERS=True`. Not offered if the email or username already
    belongs to a Waypoint account, so nobody can take one over by creating a
    matching user in Authelia.
- `OIDC_LINK_BY_EMAIL=True` skips the question when a verified email matches an
  existing account.
- You can also connect from inside Waypoint: **Account security** (user menu),
  then **Connect Authelia**.
- New accounts get no Waypoint password (Authelia only). They still accept the
  Terms on first sign-in. If Authelia says the email is verified, Waypoint
  doesn't ask to verify it again.
- On a fresh install, the first account (whether registered or via Authelia)
  becomes the site admin, as before.
- Disconnecting is blocked when Authelia is the account's only way in; add a
  passkey first.

## Security notes

- State (CSRF), nonce (replay) and PKCE S256 on every attempt; attempts expire
  after 10 minutes and can't be reused.
- ID token signature checked against Authelia's published keys (RS256/384/512,
  PS*, ES256/384/512; unsigned and HMAC tokens are rejected); issuer, audience,
  expiry and nonce validated; the userinfo subject must match.
- Callback rate-limited per client.
- Tests: `tracker/tests/test_oidc.py` (runs against a fake provider with real
  signed tokens).
