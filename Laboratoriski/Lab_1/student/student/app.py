"""
Апликација за регистрација и најава (CLI).

Пуштање:  python app.py
Базата е users.json (корисник → зачуван хеш). Лозинките не се чуваат.
"""
import getpass
import json
import os

import auth

limiter = auth.LoginLimiter()


def _db_path() -> str:
    return os.environ.get("AUTH_DB", "users.json")


def _load() -> dict:
    path = _db_path()
    if not os.path.exists(path):
        return {}
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def _save(db: dict) -> None:
    with open(_db_path(), "w", encoding="utf-8") as f:
        json.dump(db, f, indent=2, ensure_ascii=False)


def register(username: str, password: str) -> bool:
    db = _load()
    if username in db or auth.validate_password(username, password):
        return False
    db[username] = auth.hash_password(password)
    _save(db)
    return True


def login(username: str, password: str) -> bool:
    if limiter.is_locked(username):
        return False
    db = _load()
    stored = db.get(username)
    if stored is None or not auth.verify_password(stored, password):
        limiter.record_failure(username)
        return False
    limiter.record_success(username)
    if auth.needs_rehash(stored):                  # надградба на хешот при најава
        db[username] = auth.hash_password(password)
        _save(db)
    return True


def main() -> None:
    while True:
        akcija = input("\n[r] регистрирај · [l] најави се · [q] излез: ").strip().lower()
        if akcija == "q":
            break
        if akcija not in ("r", "l"):
            continue
        username = input("корисник: ").strip()
        password = getpass.getpass("лозинка: ")
        if akcija == "r":
            problems = auth.validate_password(username, password)
            if problems:
                print("Лозинката не е прифатена:", "; ".join(problems))
            else:
                print("Регистриран." if register(username, password) else "Корисникот веќе постои.")
        else:
            print("Успешна најава." if login(username, password) else "Неуспешна најава.")


if __name__ == "__main__":
    main()
