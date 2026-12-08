"""
Автентикација со лозинка од Лаб 1: хеширање (Argon2id), политика на лозинка и заклучување.

Не го менувајте. Лаб 2 се надоврзува на ова.
Ако сакате, ставете го овде вашиот auth.py од Лаб 1: имињата на функциите се исти
(hash_password, verify_password, needs_rehash, validate_password, LoginLimiter).
"""
import hashlib
import hmac
import os
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

ph = PasswordHasher()


# ── Ниво 1 ──
def hash_password_sha256(password: str) -> str:
    salt = os.urandom(16)
    return f"{salt.hex()}${hashlib.sha256(salt + password.encode()).hexdigest()}"


def verify_password_sha256(stored: str, password: str) -> bool:
    try:
        salt_hex, hash_hex = stored.split("$")
        salt = bytes.fromhex(salt_hex)
    except ValueError:
        return False
    kandidat = hashlib.sha256(salt + password.encode()).hexdigest()
    return hmac.compare_digest(kandidat, hash_hex)


# ── Ниво 2 ──
def hash_password(password: str) -> str:
    return ph.hash(password)


def verify_password(stored: str, password: str) -> bool:
    if stored.startswith("$argon2"):
        try:
            return ph.verify(stored, password)
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False
    return verify_password_sha256(stored, password)


def needs_rehash(stored: str) -> bool:
    return (not stored.startswith("$argon2id$")) or ph.check_needs_rehash(stored)


# ── Ниво 3 ──
_COMMON = None


def _common() -> set:
    global _COMMON
    if _COMMON is None:
        text = (Path(__file__).parent / "wordlist.txt").read_text(encoding="utf-8")
        _COMMON = {w.strip().lower() for w in text.splitlines() if w.strip()}
    return _COMMON


def validate_password(username: str, password: str) -> list[str]:
    problems = []
    if len(password) < 10:
        problems.append("пократка од 10 знаци")
    if password.lower() in _common():
        problems.append("е во листата на чести лозинки")
    if username and username.lower() in password.lower():
        problems.append("го содржи корисничкото име")
    return problems


class LoginLimiter:
    def __init__(self, max_attempts: int = 5, lock_seconds: int = 60, now=time.monotonic):
        self.max_attempts = max_attempts
        self.lock_seconds = lock_seconds
        self.now = now
        self._failures = {}        # username -> број на последователни грешки
        self._locked_until = {}    # username -> време до кога е заклучен

    def is_locked(self, username: str) -> bool:
        until = self._locked_until.get(username)
        if until is None:
            return False
        if self.now() >= until:                       # заклучувањето истече
            del self._locked_until[username]
            self._failures.pop(username, None)
            return False
        return True

    def record_failure(self, username: str) -> None:
        self._failures[username] = self._failures.get(username, 0) + 1
        if self._failures[username] >= self.max_attempts:
            self._locked_until[username] = self.now() + self.lock_seconds

    def record_success(self, username: str) -> None:
        self._failures.pop(username, None)
        self._locked_until.pop(username, None)
