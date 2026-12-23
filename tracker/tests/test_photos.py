"""Photo privacy (no EXIF/GPS) and thumbnails."""
import io
import shutil
import tempfile
from pathlib import Path

from django.core.files.uploadedfile import SimpleUploadedFile
from django.core.management import call_command
from django.test import override_settings
from django.urls import reverse
from PIL import Image

from tracker.models import THUMBNAIL_SIZE, Location, Photo
from tracker.tests.helpers import AppTestCase

GPS_IFD = 0x8825


def jpeg_with_gps(size=(1600, 1200)):
    img = Image.new("RGB", size, "teal")
    exif = Image.Exif()
    exif[0x010F] = "PhoneMaker"          # Make
    exif[0x0112] = 1                     # Orientation
    exif.get_ifd(GPS_IFD).update({1: "N", 2: (45.0, 30.0, 0.0), 3: "W", 4: (122.0, 40.0, 0.0)})
    buf = io.BytesIO()
    img.save(buf, format="JPEG", exif=exif)
    return SimpleUploadedFile("phone.jpg", buf.getvalue(), content_type="image/jpeg")


class PhotoTests(AppTestCase):
    def setUp(self):
        self.media = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.media)
        o = override_settings(MEDIA_ROOT=self.media)
        o.enable()
        self.addCleanup(o.disable)
        self.user = self.make_user("alice")
        self.place = Location.objects.create(name="Blue Door", created_by=self.user)

    def upload(self, f=None):
        return Photo.objects.create(location=self.place, image=f or jpeg_with_gps(), uploaded_by=self.user)

    def test_original_has_no_exif_or_gps(self):
        photo = self.upload()
        with Image.open(photo.image.path) as img:
            exif = img.getexif()
            self.assertEqual(dict(exif.get_ifd(GPS_IFD)), {})
            self.assertNotIn(0x010F, exif)

    def test_thumbnail_is_small_jpeg_without_metadata(self):
        photo = self.upload()
        self.assertTrue(photo.thumbnail)
        with Image.open(photo.thumbnail.path) as t:
            self.assertEqual(t.format, "JPEG")
            self.assertEqual(max(t.size), THUMBNAIL_SIZE)
            self.assertEqual(t.size, (640, 480))
            self.assertEqual(len(t.getexif()), 0)
        self.assertLess(Path(photo.thumbnail.path).stat().st_size, Path(photo.image.path).stat().st_size)
        self.assertEqual(photo.thumb_url, photo.thumbnail.url)

    def test_small_photo_is_not_enlarged(self):
        photo = self.upload(jpeg_with_gps((300, 200)))
        with Image.open(photo.thumbnail.path) as t:
            self.assertEqual(t.size, (300, 200))

    def test_transparent_png_gets_a_white_background(self):
        buf = io.BytesIO()
        Image.new("RGBA", (50, 50), (255, 0, 0, 0)).save(buf, format="PNG")
        photo = self.upload(SimpleUploadedFile("t.png", buf.getvalue(), content_type="image/png"))
        with Image.open(photo.thumbnail.path) as t:
            self.assertEqual(t.convert("RGB").getpixel((25, 25)), (255, 255, 255))

    def test_pages_use_thumbnails(self):
        photo = self.upload()
        self.login(self.user)
        html = self.client.get(reverse("location_detail", args=[self.place.pk])).content.decode()
        self.assertIn(photo.thumbnail.url, html)
        geo = self.client.get(reverse("locations_geojson")).content.decode()
        if "photo" in geo:
            self.assertNotIn(photo.image.url, geo)

    def test_rotate_rebuilds_the_thumbnail(self):
        photo = self.upload()
        self.login(self.user)
        self.client.post(reverse("photo_rotate", args=[self.place.pk, photo.pk]), {"direction": "cw"})
        photo.refresh_from_db()
        with Image.open(photo.thumbnail.path) as t:
            self.assertEqual(t.size, (480, 640))

    def test_deleting_the_place_removes_photo_files(self):
        photo = self.upload()
        paths = [Path(photo.image.path), Path(photo.thumbnail.path)]
        with self.captureOnCommitCallbacks(execute=True):
            self.place.delete()
        for p in paths:
            self.assertFalse(p.exists(), p)

    def test_backfill_command(self):
        photo = self.upload()
        Path(photo.thumbnail.path).unlink()
        Photo.objects.filter(pk=photo.pk).update(thumbnail="")
        photo.refresh_from_db()
        self.assertEqual(photo.thumb_url, photo.image.url)   # falls back
        out = io.StringIO()
        call_command("make_thumbnails", stdout=out)
        self.assertIn("1 made", out.getvalue())
        photo.refresh_from_db()
        self.assertTrue(Path(photo.thumbnail.path).exists())
