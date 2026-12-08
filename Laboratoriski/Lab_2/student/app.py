"""
Апликација за регистрација и најава со двофакторна автентикација (CLI).

Пуштање:  python app.py
Базата е users2.json (корисник → запис). Лозинката е хеширана, а тајната за TOTP е запечатена.
Не го менувајте. Вие ги пополнувате totp.py, sessions.py и protect.py.

Тек на регистрација (двофазна):
    register_start   → запис „pending“ + тајна и QR за апликацијата на телефон
    register_confirm → точен код → запис „active“
Тек на најава (два чекора):
    login_password   → лозинка во ред → сесија во состојба „mfa“ (НЕ е најава!)
    login_code       → точен код (или login_recovery) → нова сесија „active“
"""
import getpass
import json
import os

import auth
import protect
import totp
from sessions import SessionStore, session_cookie

limiter = auth.LoginLimiter()     # заклучувањето од Лаб 1; за кодовите има посебен клуч „otp:<корисник>“
sessions = SessionStore()


# ───────────────────────────  база и клуч  ───────────────────────────
def _db_path() -> str:
    return os.environ.get("AUTH_DB", "users2.json")


def _load() -> dict:
    path = _db_path()
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save(db: dict) -> None:
    with open(_db_path(), "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)


def _key() -> bytes:
    """32-бајтен клуч за запечатување на тајните: променливата MFA_KEY (hex) или датотеката mfa.key."""
    hexkey = os.environ.get("MFA_KEY")
    if hexkey:
        return bytes.fromhex(hexkey)
    path = os.path.join(os.path.dirname(os.path.abspath(_db_path())), "mfa.key")
    if not os.path.exists(path):
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(os.urandom(32).hex())
    with open(path, encoding="utf-8") as f:
        return bytes.fromhex(f.read().strip())


def _otp_key(username: str) -> str:
    return f"otp:{username}"


def _secret_of(username: str, rec: dict) -> str | None:
    return protect.open_secret(rec["secret"], _key(), username.encode())


# ───────────────────────────  регистрација  ───────────────────────────
def register_start(username: str, password: str) -> dict | None:
    """Прва фаза. Враќа {"secret", "uri"} за апликацијата на телефон, или None ако е одбиено."""
    db = _load()
    if not username or auth.validate_password(username, password):
        return None
    if username in db and db[username]["status"] == "active":
        return None
    secret = totp.new_secret()
    db[username] = {
        "hash": auth.hash_password(password),
        "status": "pending",                       # регистрацијата не е завршена додека не се провери вториот фактор
        "role": "user",
        "secret": protect.seal_secret(secret, _key(), username.encode()),
        "last_step": -1,                           # последниот искористен 30-секунден чекор (против replay)
        "recovery": [],
    }
    _save(db)
    return {"secret": secret, "uri": totp.provisioning_uri(secret, username)}


def register_confirm(username: str, code: str, now: float | None = None) -> bool:
    """Втора фаза. Точен код → корисникот станува „active“."""
    db = _load()
    rec = db.get(username)
    if rec is None or rec["status"] != "pending" or limiter.is_locked(_otp_key(username)):
        return False
    secret = _secret_of(username, rec)
    step = totp.verify_totp(secret, code, now) if secret else None
    if step is None:
        limiter.record_failure(_otp_key(username))
        return False
    limiter.record_success(_otp_key(username))
    rec["status"] = "active"
    rec["last_step"] = step                        # овој код е веќе искористен
    _save(db)
    return True


def issue_recovery_codes(username: str) -> list[str]:
    """Прави нови резервни кодови (ги враќа само сега). Во базата одат само нивните хешови."""
    db = _load()
    rec = db.get(username)
    if rec is None or rec["status"] != "active":
        return []
    codes, hashes = protect.generate_recovery_codes()
    rec["recovery"] = hashes
    _save(db)
    return codes


# ───────────────────────────  најава во два чекора  ───────────────────────────
def login_password(username: str, password: str) -> str | None:
    """Чекор 1. Точна лозинка → ID на сесија во состојба „mfa“ (уште не е најавен). Инаку None."""
    if limiter.is_locked(username):
        return None
    db = _load()
    rec = db.get(username)
    if rec is None or not auth.verify_password(rec["hash"], password):
        limiter.record_failure(username)
        return None
    if rec["status"] != "active":
        return None                                # регистрацијата не е завршена
    limiter.record_success(username)               # го брише само бројачот за лозинка, не и оној за код
    if auth.needs_rehash(rec["hash"]):
        rec["hash"] = auth.hash_password(password)
        _save(db)
    return sessions.create(username, state="mfa")


def _finish_login(mfa_sid: str, check) -> str | None:
    """Заедничко за login_code и login_recovery: чекор 2, заклучување, па нова „active“ сесија."""
    s = sessions.get(mfa_sid, state="mfa")
    if s is None:
        return None
    username = s["username"]
    if limiter.is_locked(_otp_key(username)):
        return None
    db = _load()
    rec = db[username]
    if not check(username, rec):
        limiter.record_failure(_otp_key(username))
        return None
    limiter.record_success(_otp_key(username))
    _save(db)
    return sessions.rotate(mfa_sid, new_state="active")   # НОВ ID: старото (mfa) повеќе не важи


def login_code(mfa_sid: str, code: str, now: float | None = None) -> str | None:
    """Чекор 2 со код од апликацијата. Враќа ID на „active“ сесија или None."""
    def check(username: str, rec: dict) -> bool:
        secret = _secret_of(username, rec)
        step = totp.verify_totp_once(secret, code, rec["last_step"], now) if secret else None
        if step is None:
            return False
        rec["last_step"] = step
        return True
    return _finish_login(mfa_sid, check)


def login_recovery(mfa_sid: str, code: str) -> str | None:
    """Чекор 2 со резервен код (важи еднаш). Враќа ID на „active“ сесија или None."""
    def check(username: str, rec: dict) -> bool:
        rest = protect.use_recovery_code(rec["recovery"], code)
        if rest is None:
            return False
        rec["recovery"] = rest
        return True
    return _finish_login(mfa_sid, check)


# ───────────────────────────  сесија  ───────────────────────────
def whoami(sid: str) -> str | None:
    """Корисникот на потполно најавена сесија, или None."""
    s = sessions.get(sid, state="active")
    return s["username"] if s else None


def logout(sid: str) -> None:
    sessions.destroy(sid)


# ───────────────────────────  CLI  ───────────────────────────
def _show_qr(uri: str) -> None:
    try:
        import qrcode
    except ImportError:
        return
    qr = qrcode.QRCode(border=1)
    qr.add_data(uri)
    qr.make(fit=True)
    qr.print_ascii(invert=True)


def _cli_register() -> None:
    username = input("корисник: ").strip()
    password = getpass.getpass("лозинка: ")
    problems = auth.validate_password(username, password)
    if problems:
        print("Лозинката не е прифатена:", "; ".join(problems))
        return
    info = register_start(username, password)
    if info is None:
        print("Корисникот веќе постои.")
        return
    print("\nСкенирајте го QR кодот со апликацијата за кодови (или внесете ја тајната рачно):")
    _show_qr(info["uri"])
    print("тајна:", info["secret"])
    code = input("код од апликацијата: ").replace(" ", "")
    if not register_confirm(username, code):
        print("Погрешен код. Регистрацијата не е завршена (пробајте повторно со [r]).")
        return
    print("Регистрацијата е завршена.")
    codes = issue_recovery_codes(username)
    if codes:
        print("\nРезервни кодови (се прикажуваат само сега, секој важи еднаш):")
        for c in codes:
            print("  ", c)


def _cli_login() -> None:
    username = input("корисник: ").strip()
    password = getpass.getpass("лозинка: ")
    mfa_sid = login_password(username, password)
    if mfa_sid is None:
        print("Неуспешна најава.")
        return
    code = input("код од апликацијата (или „r“ за резервен код): ").replace(" ", "")
    if code.lower() == "r":
        sid = login_recovery(mfa_sid, input("резервен код: ").strip())
    else:
        sid = login_code(mfa_sid, code)
    if sid is None:
        print("Неуспешна најава.")
        return
    print("Успешна најава. Серверот праќа:\n  " + session_cookie(sid))
    while True:
        akcija = input("\n[p] профил · [o] одјава: ").strip().lower()
        if akcija == "p":
            user = whoami(sid)
            if user is None:
                print("Сесијата истече.")
                return
            print("најавен како", user)
        elif akcija == "o":
            logout(sid)
            print("Одјавени сте.")
            return


def main() -> None:
    while True:
        akcija = input("\n[r] регистрирај · [l] најави се · [q] излез: ").strip().lower()
        if akcija == "q":
            break
        try:
            if akcija == "r":
                _cli_register()
            elif akcija == "l":
                _cli_login()
        except NotImplementedError as e:
            print("Уште не е имплементирано:", e)


if __name__ == "__main__":
    main()
