"""
Pixel-diff visualization: highlight changed pixels in red (numpy + Pillow).
"""

from __future__ import annotations

from pathlib import Path

import numpy as np
from PIL import Image


def create_diff_image(
    original: str | Path | Image.Image,
    watermarked: str | Path | Image.Image,
) -> Image.Image:
    """
    Compare RGB images pixel-by-pixel; changed pixels are set to pure red on the watermarked base.
    """
    o = np.asarray(
        original.convert("RGB") if isinstance(original, Image.Image) else Image.open(original).convert("RGB")
    )
    w = np.asarray(
        watermarked.convert("RGB")
        if isinstance(watermarked, Image.Image)
        else Image.open(watermarked).convert("RGB")
    )
    if o.shape != w.shape:
        raise ValueError("Original and watermarked images must have the same dimensions")

    diff_mask = np.any(o != w, axis=-1)
    out = w.copy()
    out[diff_mask] = np.array([255, 0, 0], dtype=np.uint8)
    return Image.fromarray(out, mode="RGB")
