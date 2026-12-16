"""TOTP-based MFA helpers (stdlib only, no external provider required)."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

from app.config import MFA_ISSUER


def generate_totp_secret() -> str:
    # 20 random bytes -> base32 secret (160-bit), common for TOTP.
    return base64.b32encode(os.urandom(20)).decode("utf-8").rstrip("=")


def _hotp(secret: str, counter: int, digits: int = 6) -> str:
    key = base64.b32decode(secret.upper() + "=" * ((8 - len(secret) % 8) % 8))
    msg = struct.pack(">Q", counter)
    digest = hmac.new(key, msg, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code = (struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_code(secret: str, for_time: int | None = None, period: int = 30, digits: int = 6) -> str:
    t = int(time.time() if for_time is None else for_time)
    return _hotp(secret, t // period, digits=digits)


def build_otpauth_uri(*, secret: str, email: str, issuer: str = MFA_ISSUER) -> str:
    label = quote(f"{issuer}:{email}")
    issuer_q = quote(issuer)
    return f"otpauth://totp/{label}?secret={secret}&issuer={issuer_q}&algorithm=SHA1&digits=6&period=30"


def verify_totp(secret: str, code: str, *, valid_window: int = 1) -> bool:
    code = (code or "").strip().replace(" ", "")
    if not code.isdigit():
        return False
    now = int(time.time())
    for offset in range(-valid_window, valid_window + 1):
        if totp_code(secret, for_time=now + offset * 30) == code:
            return True
    return False
