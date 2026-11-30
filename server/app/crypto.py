"""Cryptographic primitives for OGK-Server.

Provides:
- AES-256-GCM encryption/decryption for sensitive fields at rest (F5).
- HMAC-SHA256 policy payload signing and verification (Section 2A).
- SHA-256 token/secret hashing for database storage and revocation lists (F5).
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from server.app.config import get_settings


def encrypt_field(plaintext: str, key: bytes | None = None) -> str:
    """Encrypt a UTF-8 string using AES-256-GCM. Returns base64url(nonce || ciphertext)."""
    aes_key = key if key is not None else get_settings().get_master_key_bytes()
    nonce = os.urandom(12)  # 96-bit standard GCM nonce
    aesgcm = AESGCM(aes_key)
    ciphertext = aesgcm.encrypt(nonce, plaintext.encode("utf-8"), associated_data=None)
    return base64.urlsafe_b64encode(nonce + ciphertext).decode("ascii")


def decrypt_field(token: str, key: bytes | None = None) -> str:
    """Decrypt a base64url(nonce || ciphertext) string encrypted with AES-256-GCM."""
    aes_key = key if key is not None else get_settings().get_master_key_bytes()
    raw = base64.urlsafe_b64decode(token.encode("ascii"))
    if len(raw) < 12 + 16:
        raise ValueError("Invalid encrypted payload length.")
    nonce, ciphertext = raw[:12], raw[12:]
    aesgcm = AESGCM(aes_key)
    plaintext = aesgcm.decrypt(nonce, ciphertext, associated_data=None)
    return plaintext.decode("utf-8")


def hash_token(raw_token: str) -> str:
    """Return hex SHA-256 digest of a token, pairing code, or fingerprint."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def canonical_json(payload: dict[str, Any]) -> str:
    """Serialize a dictionary deterministically for HMAC signing."""
    return json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sign_policy_payload(payload_json: str, secret: str) -> str:
    """Compute HMAC-SHA256 hex digest over canonical policy JSON."""
    return hmac.new(
        secret.encode("utf-8"),
        payload_json.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def verify_policy_signature(payload_json: str, signature_hex: str, secret: str) -> bool:
    """Constant-time verification of HMAC-SHA256 policy signature."""
    expected = sign_policy_payload(payload_json, secret)
    return hmac.compare_digest(expected, signature_hex)


# ---------------------------------------------------------------------------
# Pure-Python RFC 6238 TOTP (2FA) Helpers (F5)
# ---------------------------------------------------------------------------
import secrets as _secrets
import struct as _struct
import time as _time
from urllib.parse import quote as _url_quote


def generate_totp_secret() -> str:
    """Generate a random 160-bit Base32 TOTP secret (compatible with Google Authenticator)."""
    return base64.b32encode(_secrets.token_bytes(20)).decode("ascii").rstrip("=")


def build_totp_uri(secret: str, email: str, issuer: str = "KidGate") -> str:
    """Build standard otpauth:// URI for authenticator apps."""
    label = _url_quote(f"{issuer}:{email}")
    iss = _url_quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={iss}&digits=6&period=30"


def _totp_at(secret: str, counter: int) -> str:
    padded = secret.strip().upper()
    padded += "=" * ((8 - len(padded) % 8) % 8)
    key = base64.b32decode(padded, casefold=True)
    msg = _struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = (_struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code_int:06d}"


def verify_totp_code(secret: str, code: str, *, window: int = 1, now_ts: float | None = None) -> bool:
    """Constant-time verification of a 6-digit TOTP code within +/- `window` 30-second steps."""
    clean = (code or "").strip().replace(" ", "")
    if len(clean) != 6 or not clean.isdigit():
        return False
    ts = int(now_ts if now_ts is not None else _time.time())
    step = ts // 30
    for delta in range(-window, window + 1):
        if hmac.compare_digest(_totp_at(secret, step + delta), clean):
            return True
    return False
