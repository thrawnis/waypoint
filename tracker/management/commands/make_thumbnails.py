"""Create thumbnails for photos that don't have one yet (e.g. uploaded before
thumbnails existed). Safe to run any time; entrypoint.sh runs it on start."""
from django.core.management.base import BaseCommand

from tracker.models import Photo


class Command(BaseCommand):
    help = "Create missing photo thumbnails. --all rebuilds every one."

    def add_arguments(self, parser):
        parser.add_argument("--all", action="store_true", help="Rebuild existing thumbnails too.")

    def handle(self, *args, **opts):
        qs = Photo.objects.all() if opts["all"] else Photo.objects.filter(thumbnail="")
        made = failed = 0
        for photo in qs.iterator():
            if photo.make_thumbnail():
                made += 1
            else:
                failed += 1
        if made or failed or opts["verbosity"] > 1:
            self.stdout.write("Thumbnails: {} made, {} skipped (missing or unreadable image).".format(made, failed))
