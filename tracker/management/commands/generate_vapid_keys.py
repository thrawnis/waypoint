"""Print a new VAPID key pair for push notifications (docs/push-notifications.md)."""
from django.core.management.base import BaseCommand

from tracker.push import generate_keypair


class Command(BaseCommand):
    help = "Generate a VAPID key pair for Web Push. Put the private key in .env."

    def handle(self, *args, **opts):
        private, public = generate_keypair()
        self.stdout.write("Add to .env (keep the private key secret):\n")
        self.stdout.write("WEBPUSH_VAPID_PRIVATE_KEY={}".format(private))
        self.stdout.write("WEBPUSH_VAPID_SUBJECT=mailto:you@example.com\n")
        self.stdout.write("Public key (sent to browsers automatically): {}".format(public))
        self.stdout.write("Changing the key later means everyone must turn notifications on again.")
