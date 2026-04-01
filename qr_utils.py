"""
QR: encode a URL string; decode QR image back to URL string.
Requires pyzbar + system ZBar where applicable.
"""

from __future__ import annotations

from pathlib import Path
from urllib.parse import urlparse

import qrcode
from PIL import Image
from pyzbar.pyzbar import decode

_ERROR_CORRECTION = qrcode.constants.ERROR_CORRECT_M


def generate_qr(url: str) -> Image.Image:
    """Build a QR image containing the URL string; returns RGB PIL Image."""
    qr = qrcode.QRCode(
        version=None,
        error_correction=_ERROR_CORRECTION,
        box_size=10,
        border=4,
    )
    qr.add_data(url)
    qr.make(fit=True)
    img = qr.make_image(fill_color="black", back_color="white")
    if hasattr(img, "get_image"):
        img = img.get_image()
    return img.convert("RGB")


def scan_qr(image: str | Path | Image.Image) -> str:
    """
    Decode first QR in image; return payload as string (expected: http(s) URL).
    """
    pil = (
        image.convert("RGB")
        if isinstance(image, Image.Image)
        else Image.open(image).convert("RGB")
    )
    results = decode(pil)
    if not results:
        raise ValueError("No QR code found in image")
    raw = results[0].data.decode("utf-8").strip()
    if not raw:
        raise ValueError("Empty QR payload")
    # Loose validation: should look like a URL for this app
    p = urlparse(raw)
    if p.scheme not in ("http", "https"):
        raise ValueError("QR payload is not an http(s) URL")
    return raw
