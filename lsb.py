"""
LSB steganography: embed and extract UTF-8 payloads in RGB images.
Payload is terminated by the delimiter ###END### (embedded as part of the bit stream).
"""

from __future__ import annotations

from pathlib import Path

from PIL import Image

# Must match extraction; embedded after user message bytes
_END_MARKER = "###END###"


def _to_pil(image: str | Path | Image.Image) -> Image.Image:
    if isinstance(image, Image.Image):
        return image.copy()
    return Image.open(image).convert("RGB")


def _payload_to_bits(payload: bytes) -> str:
    return "".join(format(b, "08b") for b in payload)


def embed_data(image: str | Path | Image.Image, message: str) -> Image.Image:
    """
    Embed `message` into LSB of RGB channels; append ###END### internally.
    Returns a new RGB PIL Image (caller saves if needed).
    """
    full = (message + _END_MARKER).encode("utf-8")
    bits = _payload_to_bits(full)

    img = _to_pil(image).convert("RGB")
    pixels = list(img.getdata())
    capacity = len(pixels) * 3
    if len(bits) > capacity:
        raise ValueError(
            f"Message too long: need {len(bits)} bits, image capacity is {capacity} bits"
        )

    bit_idx = 0
    new_pixels: list[tuple[int, int, int]] = []
    for r, g, b in pixels:
        if bit_idx < len(bits):
            r = (r & ~1) | int(bits[bit_idx])
            bit_idx += 1
        if bit_idx < len(bits):
            g = (g & ~1) | int(bits[bit_idx])
            bit_idx += 1
        if bit_idx < len(bits):
            b = (b & ~1) | int(bits[bit_idx])
            bit_idx += 1
        new_pixels.append((r, g, b))

    out = Image.new("RGB", img.size)
    out.putdata(new_pixels)
    return out


def extract_data(image: str | Path | Image.Image) -> str:
    """
    Read LSB bits, reconstruct bytes, stop at ###END### delimiter.
    Returns the message before the delimiter.
    """
    img = _to_pil(image).convert("RGB")
    pixels = list(img.getdata())
    bits: list[str] = []
    for r, g, b in pixels:
        bits.append(str(r & 1))
        bits.append(str(g & 1))
        bits.append(str(b & 1))

    bitstring = "".join(bits)
    n_bytes = len(bitstring) // 8
    if n_bytes == 0:
        raise ValueError("Image too small")

    raw = bytes(int(bitstring[i : i + 8], 2) for i in range(0, n_bytes * 8, 8))
    end_b = _END_MARKER.encode("utf-8")
    if end_b not in raw:
        raise ValueError("No watermark delimiter found (###END###)")

    msg_bytes = raw.split(end_b, 1)[0]
    return msg_bytes.decode("utf-8")


def message_bits_preview(message: str, max_bits: int = 128) -> str:
    """Bonus: first N bits of the embedded bit stream (message + delimiter)."""
    full = (message + _END_MARKER).encode("utf-8")
    bits = _payload_to_bits(full)
    clip = bits[:max_bits]
    if len(bits) > max_bits:
        clip += "..."
    return clip
