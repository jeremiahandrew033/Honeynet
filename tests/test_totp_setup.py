"""Local QR encoding regression; never transmit a provisioning URI."""
from base64 import b64decode
from io import BytesIO
from unittest import TestCase
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit
import pyotp
from PIL import Image
from src.totp_setup import provisioning_qr


class TotpSetupTests(TestCase):
    def test_qr_encodes_standard_provisioning_uri(self):
        secret = pyotp.random_base32()
        with patch("src.totp_setup.qrcode.QRCode") as qr:
            instance = qr.return_value
            instance.make_image.return_value.save.side_effect = lambda stream, **kw: stream.write(b"test")
            provisioning_qr(secret, "qr_test")
            uri = instance.add_data.call_args.args[0]
            parsed = urlsplit(uri)
            params = parse_qs(parsed.query)
            self.assertEqual((parsed.scheme, parsed.netloc), ("otpauth", "totp"))
            self.assertEqual(params["secret"], [secret])
            self.assertEqual(params["issuer"], ["Honeynet"])
            self.assertIn("qr_test", parsed.path)
    def test_generated_png_is_square(self):
        qr = provisioning_qr(pyotp.random_base32(), "qr_test")
        prefix, data = qr.split(",", 1)
        self.assertEqual(prefix, "data:image/png;base64")
        with Image.open(BytesIO(b64decode(data, validate=True))) as image:
            self.assertEqual(image.format, "PNG")
            self.assertEqual(image.width, image.height)
            self.assertGreater(image.width, 100)
            image.verify()
