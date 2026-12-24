"""Овој дел не го менувајте: шифрирање на тајните и резервни кодови."""
from __future__ import annotations

import base64
import binascii
import os
import secrets

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import auth


def seal_secret(secret_b32: str, key: bytes, aad: bytes = b"") -> str:
    nonce = os.urandom(12)
    ct = AESGCM(key).encrypt(nonce, secret_b32.encode(), aad)
    return base64.b64encode(nonce + ct).decode()


def open_secret(sealed: str, key: bytes, aad: bytes = b"") -> str | None:
    try:
        raw = base64.b64decode(sealed, validate=True)
        return AESGCM(key).decrypt(raw[:12], raw[12:], aad).decode()
    except (InvalidTag, binascii.Error, ValueError, TypeError):
        return None


def generate_recovery_codes(n: int = 8) -> tuple[list[str], list[str]]:
    codes = []
    while len(codes) < n:
        c = f"{secrets.token_hex(4)}-{secrets.token_hex(4)}"
        if c not in codes:
            codes.append(c)
    return codes, [auth.hash_password(c) for c in codes]


def use_recovery_code(hashes: list[str], code: str) -> list[str] | None:
    if not isinstance(code, str):
        return None
    code = code.strip().lower()
    for i, h in enumerate(hashes):
        if auth.verify_password(h, code):
            return hashes[:i] + hashes[i + 1:]
    return None
