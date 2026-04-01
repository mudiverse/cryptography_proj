"""
RSA signing and verification using SHA-256 and PKCS#1 v1.5 (via `rsa` library).
Operates on raw bytes (e.g. watermarked image bytes).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

import rsa

_ROOT = Path(__file__).resolve().parent
_KEYS_DIR = _ROOT / "keys"
_PUBLIC_PATH = _KEYS_DIR / "public.pem"
_PRIVATE_PATH = _KEYS_DIR / "private.pem"


def load_keys() -> tuple[rsa.PublicKey, rsa.PrivateKey]:
    """Load public and private keys from /keys."""
    if not _PUBLIC_PATH.is_file() or not _PRIVATE_PATH.is_file():
        raise FileNotFoundError(
            f"Expected keys at {_PUBLIC_PATH} and {_PRIVATE_PATH}. Run generate_keys.py first."
        )
    with open(_PUBLIC_PATH, "rb") as f:
        pub = rsa.PublicKey.load_pkcs1(f.read())
    with open(_PRIVATE_PATH, "rb") as f:
        priv = rsa.PrivateKey.load_pkcs1(f.read())
    return pub, priv


def sign_file(image_bytes: bytes) -> bytes:
    """SHA-256 hash of bytes, sign with private key."""
    _, priv = load_keys()
    return rsa.sign(image_bytes, priv, "SHA-256")


def verify_file(image_bytes: bytes, signature: bytes) -> bool:
    """Verify signature against image bytes using public key."""
    pub, _ = load_keys()
    try:
        rsa.verify(image_bytes, signature, pub)
        return True
    except rsa.VerificationError:
        return False


def sha256_hex(data: bytes) -> str:
    """SHA-256 hex digest of bytes (for UI)."""
    return hashlib.sha256(data).hexdigest()


def file_sha256_hex(file_path: str | Path) -> str:
    """SHA-256 hex digest of file on disk."""
    return sha256_hex(Path(file_path).read_bytes())
