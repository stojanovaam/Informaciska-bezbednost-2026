"""Овој дел не го менувајте: еднократни кодови (TOTP)."""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

PERIOD = 30


def new_secret() -> str:
    return base64.b32encode(os.urandom(20)).decode()


def provisioning_uri(secret_b32: str, username: str, issuer: str = "FINKI-IB") -> str:
    label = quote(f"{issuer}:{username}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period={PERIOD}")


def totp_at(secret_b32: str, t: float, digits: int = 6) -> str:
    return hotp(base64.b32decode(secret_b32), int(t) // PERIOD, digits)


def hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    h = hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = h[-1] & 0x0F
    broj = int.from_bytes(h[offset:offset + 4], "big") & 0x7FFFFFFF
    return f"{broj % 10 ** digits:0{digits}d}"


def verify_totp(secret_b32: str, code: str, now: float | None = None, window: int = 1) -> int | None:
    if not isinstance(code, str) or len(code) != 6 or not (code.isascii() and code.isdigit()):
        return None
    try:
        secret = base64.b32decode(secret_b32, casefold=True)
    except (binascii.Error, ValueError, TypeError):
        return None
    step = int(time.time() if now is None else now) // PERIOD
    for pomestuvanje in range(-window, window + 1):
        if hmac.compare_digest(code, hotp(secret, step + pomestuvanje)):
            return step + pomestuvanje
    return None


def verify_totp_once(secret_b32: str, code: str, last_step: int,
                     now: float | None = None, window: int = 1) -> int | None:
    step = verify_totp(secret_b32, code, now, window)
    if step is None or step <= last_step:
        return None
    return step
