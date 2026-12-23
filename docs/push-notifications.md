# Push notifications

Waypoint can send a notification to a phone or computer when:

- a linked account **adds a review for you** (it then waits on *Reviews for me*), or
- someone **asks to join one of your groups** (every member is notified).

People turn it on per device, on **Account security → Notifications**. It's
off on the server until you set a key.

## Privacy

- The text is always generic: "A linked account added a review for you. Tap
  to look it over." / "Someone asked to join one of your groups." No names,
  places, ratings or review text. That's what shows on a lock screen, and it
  is all that passes through Apple's, Google's or Mozilla's push service.
- The message is also end-to-end encrypted to the device (RFC 8291), so the
  push service can't read even that.
- The server only sends to the known push services (Apple, Google, Mozilla,
  Microsoft), never to an address a browser makes up.
- Devices are listed on the Account security page and can be removed there.
  Deleting an account removes its devices. "Download my data" lists them.

## Turn it on

1. Generate a key pair once:

   ```bash
   docker compose exec app python manage.py generate_vapid_keys
   ```

2. Put the two lines it prints in `.env`, with your own contact address
   (Apple requires one; it's only seen by the push services):

   ```
   WEBPUSH_VAPID_PRIVATE_KEY=...
   WEBPUSH_VAPID_SUBJECT=mailto:you@example.com
   ```

3. `./rebuild.sh --force`

Keep the private key secret, and keep it: changing it means everyone has to
turn notifications on again. It's included in nothing else (not backups,
not exports), so store it with your other secrets.

The server must be reachable over **HTTPS** (Cloudflare Tunnel is fine), and
must be able to reach `web.push.apple.com`, `fcm.googleapis.com`,
`updates.push.services.mozilla.com` and `*.notify.windows.com` on port 443.

## iPhone and iPad

Web push on iOS needs iOS 16.4 or later and only works in the **home-screen
app**: Safari → Share → Add to Home Screen, open Waypoint from the home
screen, then Account security → Notifications → **Turn on for this device**.
The page explains this when opened in plain Safari. iOS asks for permission
only after a tap, which is why there's a button rather than a prompt.

## How it works

- `tracker/push.py`: VAPID signing (RFC 8292, ES256), payload encryption
  (RFC 8291, aes128gcm), sending with `requests`. No extra packages.
- Notifications are sent after the database change commits, on a
  background thread, so a slow push service never slows a page down.
- A push service answering 404/410 means the device unsubscribed: its
  subscription is deleted. Network errors keep it for next time.
- `templates/pwa/sw.js`: `push` shows the notification; tapping it focuses
  an open Waypoint window or opens one, only ever on this site.
- `static/js/push.js`: the opt-in button and device status.
