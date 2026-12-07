"""Generate authenticator provisioning QR images locally, with no external service."""
from base64 import b64encode
from io import BytesIO

import pyotp
import qrcode


def provisioning_qr(secret: str, username: str) -> str:
    """Return a PNG data URI. Treat the entire image as a secret."""
    uri = pyotp.TOTP(secret).provisioning_uri(name=username, issuer_name="Honeynet")
    qr = qrcode.QRCode(error_correction=qrcode.constants.ERROR_CORRECT_M,
                       box_size=6, border=4)
    qr.add_data(uri)
    qr.make(fit=True)
    with BytesIO() as output:
        qr.make_image(fill_color="black", back_color="white").save(output, format="PNG")
        return "data:image/png;base64," + b64encode(output.getvalue()).decode("ascii")
