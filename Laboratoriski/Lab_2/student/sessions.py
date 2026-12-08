"""
Сесии на серверска страна (Ниво 2).

Сесијата е случаен ID што клиентот го носи во колаче. Серверот чува што стои зад него.
Состојби: „mfa“ = лозинката е точна, вториот фактор чека (не е најава), „active“ = потполно најавен.
Времето го добивате од self.now() (тестовите го менуваат), како кај LoginLimiter од Лаб 1.
"""
import time
import hashlib
import secrets
from http.cookies import SimpleCookie

class SessionStore:
    """TODO 4: чува сесии во меморија.

    create(username, state="active") → нов ID (стринг)
        - ID: secrets.token_urlsafe(32), т.е. 256 случајни бита (не random, не бројач, не време)
        - серверот не го чува самиот ID, туку SHA-256 од него (ако табелата протече, ID-ата не протекуваат)
    get(sid, state="active") → {"username": ..., "state": ...} или None
        - None ако ID-то е непознато/невалидно (не стринг, празно...), ако состојбата не е бараната,
          или ако сесијата истекла. Успешен get го освежува „последната активност“.
        - истекување: неактивна повеќе од idle_seconds, или постара од absolute_seconds од создавањето
    rotate(sid, new_state="active") → нов ID или None
        - важечка сесија (во која било состојба) се бриши и се прави нова за истиот корисник со new_state.
          Така „mfa → active“ добива нов ID (против session fixation). Невалидна/истечена → None
    destroy(sid) → брише (одјава). Непознат ID не фрла грешка.
    """

    def __init__(self, idle_seconds: int = 1800, absolute_seconds: int = 28800, now=time.monotonic):
        self.idle_seconds = idle_seconds
        self.absolute_seconds = absolute_seconds
        self.now = now             # функција што враќа „сега“ во секунди (тестовите ја менуваат)
        # TODO: додадете што ви треба (на пр. речник: хеш на ID → податоци)
        self._sessions: dict[str, dict] = {}  # SHA-256(sid) → {"username", "state", "created", "last_active"}

    def create(self, username: str, state: str = "active") -> str:
        sid = secrets.token_urlsafe(32)
        now = self.now()
        self._sessions[hashlib.sha256(sid.encode()).hexdigest()] = {
            "username":username,
            "state":state,
            "created":now,
            "last_active":now,
        }
        return sid

    def get(self, sid: str, state: str = "active") -> dict | None:
        if not isinstance(sid, str) or not sid:
            return None
        h=hashlib.sha256(sid.encode()).hexdigest()
        record=self._sessions.get(h)
        if record is None:
            return None
        now=self.now()
        if now - record["last_active"] > self.idle_seconds or now - record["created"] > self.absolute_seconds:
            del self._sessions[h]
            return None
        if record["state"] != state:
            return None
        record["last_active"] = now
        return {"username":record["username"], "state":record["state"]}

    def rotate(self, sid: str, new_state: str = "active") -> str | None:
        if not isinstance(sid, str) or not sid:
            return None
        h=hashlib.sha256(sid.encode()).hexdigest()
        record = self._sessions.get(h)
        if record is None:
            return None
        now=self.now()
        if now - record["last_active"] > self.idle_seconds or now - record["created"] > self.absolute_seconds:
            del self._sessions[h]
            return None
        username=record["username"]
        del self._sessions[h]
        return self.create(username, new_state)

    def destroy(self, sid: str) -> None:
        if not isinstance(sid, str) or not sid:
            return
        self._sessions.pop(hashlib.sha256(sid.encode()).hexdigest(), None)


def session_cookie(sid: str, max_age: int = 1800) -> str:
    """TODO 5: заглавието „Set-Cookie: …“ за сесијата (користете http.cookies.SimpleCookie).

    - име: __Host-sid, вредност: sid
    - HttpOnly (JavaScript не го чита), Secure (само преку HTTPS)
    - SameSite=Strict (или Lax)
    - Path=/ и без Domain (така бара префиксот __Host-)
    - Max-Age=max_age
    Врати го текстот што го враќа .output() (почнува со „Set-Cookie: “).
    """
    cookie = SimpleCookie()
    cookie["__Host-sid"] = sid
    morse1 = cookie["__Host-sid"]
    morse1["httponly"] = True
    morse1["secure"] = True
    morse1["samesite"] = "Strict"
    morse1["path"] = "/"
    morse1["max-age"] = max_age
    return morse1.output()
