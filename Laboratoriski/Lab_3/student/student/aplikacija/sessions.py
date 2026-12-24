"""Овој дел не го менувајте: сесии на серверска страна."""
from __future__ import annotations

import hashlib
import secrets
import time
from http.cookies import SimpleCookie


class SessionStore:
    def __init__(self, idle_seconds: int = 1800, absolute_seconds: int = 28800, now=time.monotonic):
        self.idle_seconds = idle_seconds
        self.absolute_seconds = absolute_seconds
        self.now = now
        self._sessions = {}        # SHA-256(sid) → {"username", "state", "created", "last_seen"}

    @staticmethod
    def _key(sid: str) -> str:
        return hashlib.sha256(sid.encode()).hexdigest()

    def _lookup(self, sid):
        if not isinstance(sid, str) or not sid:
            return None
        key = self._key(sid)
        zapis = self._sessions.get(key)
        if zapis is None:
            return None
        t = self.now()
        if t - zapis["last_seen"] > self.idle_seconds or t - zapis["created"] > self.absolute_seconds:
            del self._sessions[key]
            return None
        return zapis

    def create(self, username: str, state: str = "active") -> str:
        sid = secrets.token_urlsafe(32)
        t = self.now()
        self._sessions[self._key(sid)] = {"username": username, "state": state, "created": t, "last_seen": t}
        return sid

    def get(self, sid: str, state: str = "active") -> dict | None:
        zapis = self._lookup(sid)
        if zapis is None or zapis["state"] != state:
            return None
        zapis["last_seen"] = self.now()
        return {"username": zapis["username"], "state": zapis["state"]}

    def rotate(self, sid: str, new_state: str = "active") -> str | None:
        zapis = self._lookup(sid)
        if zapis is None:
            return None
        del self._sessions[self._key(sid)]
        return self.create(zapis["username"], new_state)

    def destroy(self, sid: str) -> None:
        if isinstance(sid, str):
            self._sessions.pop(self._key(sid), None)


def session_cookie(sid: str, max_age: int = 1800) -> str:
    c = SimpleCookie()
    c["__Host-sid"] = sid
    c["__Host-sid"].update({"path": "/", "secure": True, "httponly": True,
                            "samesite": "Strict", "max-age": max_age})
    return c.output()
