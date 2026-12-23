# Waypoint

Self-hosted places tracker: waypoints, reviews, gluten-free info, photos,
collections, friend groups and visit history. Django + Postgres in Docker;
deploy with `./rebuild.sh` (builds and restarts `main`).

## Docs

- [Home-screen app (iPhone/iPad)](docs/home-screen-app.md)
- [Single sign-on with Authelia](docs/authelia-sso.md)
- [Push notifications](docs/push-notifications.md)
- [Backups and restore](docs/backups.md)
- [Google Maps costs](docs/google-maps-costs.md)

## Development

```bash
pip install -r requirements.txt
export DEBUG=True
python manage.py migrate
python manage.py runserver
```

Tests (CI runs these on every push, on Postgres 16):

```bash
SECRET_KEY=dev python manage.py collectstatic --noinput
SECRET_KEY=dev python manage.py test
```

After adding Tailwind classes to a template, rebuild the CSS and commit it:

```bash
npm ci && npm run build
```
