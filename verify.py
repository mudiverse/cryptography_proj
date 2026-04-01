"""
Receiver policy checks and pipe-formatted watermark parsing.
Watermark text format: owner|license|timestamp
"""

from __future__ import annotations

import time
from typing import Any


def validate_receiver(input_id: str, qr_id: str) -> bool:
    """Return True if the user-supplied receiver id matches the token."""
    if not input_id or qr_id is None:
        return False
    return str(input_id).strip() == str(qr_id).strip()


def check_expiry(timestamp: Any) -> bool:
    """
    Return True if `timestamp` is still valid (not in the past).
    Accepts Unix timestamp as int/float or numeric string.
    """
    if timestamp is None:
        return False
    try:
        ts = float(timestamp)
    except (TypeError, ValueError):
        return False
    return time.time() <= ts


def parse_watermark_pipe(raw: str) -> dict[str, Any] | None:
    """
    Parse LSB message: owner|license|timestamp
    Timestamp is stored as string float in the pipe form.
    """
    parts = raw.strip().split("|")
    if len(parts) < 3:
        return None
    owner_id, license_id, ts_str = parts[0], parts[1], parts[2]
    try:
        ts = float(ts_str)
    except ValueError:
        return None
    return {"owner_id": owner_id, "license_id": license_id, "timestamp": ts}
