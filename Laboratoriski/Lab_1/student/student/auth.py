
import hashlib
import hmac
import os
import time
from pathlib import Path

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

ph = PasswordHasher()          # Argon2id со препорачани параметри


# ───────────────────────  НИВО 1 · SHA-256 + salt  ───────────────────────
def hash_password_sha256(password: str) -> str:
    """TODO 1: врати „salt$хеш“ (или друг формат што сами го одредувате).

    - salt: 16 случајни бајти (os.urandom), запишани како hex
    - хеш : SHA-256 над (salt како бајти + лозинка како бајти), како hex
    Стрингот мора да ги содржи И salt И хешот, за да може да се провери подоцна.
    raise NotImplementedError("TODO 1: пополнете hash_password_sha256 во auth.py")"""
    salt = os.urandom(16)
    hash_value = hashlib.sha256(salt+password.encode()).hexdigest()
    return salt.hex() + "$" + hash_value



def verify_password_sha256(stored: str, password: str) -> bool:
    """TODO 2: True ако лозинката одговара на зачуваниот стринг, инаку False.
    - споредбата мора да е безбедна (hmac.compare_digest)
    - расипан или непознат формат → врати False (не фрлај грешка)
    raise NotImplementedError("TODO 2: пополнете verify_password_sha256 во auth.py")"""
    try:
        salt_hex, stored_hash=stored.split("$")
        salt=bytes.fromhex(salt_hex) #salt od hex, se pretvora nazad vo bajti, za da se vidi na koj korisnik e
        if len(salt)!=16:
            return False
        digest=hashlib.sha256(salt+password.encode()).hexdigest()
        #povtorno se presmetuva sha so istiot salt"""
        return hmac.compare_digest(digest, stored_hash)
    except (ValueError, AttributeError):
        return False



# ───────────────────────  НИВО 2 · Argon2id + миграција  ───────────────────────
def hash_password(password: str) -> str:
    """TODO 3: користи Argon2id (ph.hash). Заменете го привремениот повик подолу."""
    #return hash_password_sha256(password)                  # ← привремено (Ниво 1)
    ph=PasswordHasher()
    return ph.hash(password)


def verify_password(stored: str, password: str) -> bool:
    """TODO 4:
    - ако stored започнува со '$argon2' → ph.verify(stored, password)
      (фатете VerifyMismatchError, InvalidHashError, VerificationError → False)
    - инаку е стар SHA-256 хеш → verify_password_sha256
    """
    """return verify_password_sha256(stored, password)        # ← привремено (Ниво 1)"""
    if stored.startswith("$argon2"):
        try:
            ph.verify(stored, password)
            return True
        except (VerifyMismatchError, InvalidHashError, VerificationError):
            return False
    return verify_password_sha256(stored, password)

def needs_rehash(stored: str) -> bool:
    """TODO 5: True ако хешот не е Argon2id (стар SHA-256) или е направен со
    постари параметри (ph.check_needs_rehash). Тогаш app.py го надградува при најава."""
    """return False                                      # ← привремено """
    if not stored.startswith("$argon2id$"):
        return True         #ako ne e argon2id hashot, znachi e sha-256, i treba da se nadgradi True
    return ph.check_needs_rehash(stored)
        #znachi vekje e argon2id, i kje se proveri za ponov algoritam

# ───────────────────────  НИВО 3 · политика и заклучување  ───────────────────────
def validate_password(username: str, password: str) -> list[str]:
    """TODO 6: врати листа од проблеми (празна листа = лозинката е во ред):
    - пократка од 10 знаци
    - е во wordlist.txt (споредба со мали букви)
    - го содржи корисничкото име (без разлика на големи/мали букви)
    """
    problems = []

    # dali e pokratka od 10 znaci
    if len(password) < 10:
        problems.append("Лозинката мора да има најмалку 10 знаци.")

    #dali se naogja vo wordlist.txt
    with open("wordlist.txt", "r", encoding="utf-8") as file:
        words=[word.strip().lower() for word in file ]
    if password.lower() in words:
        problems.append("Лозинката е премногу честа.")

    #dali go sodrzhi korisnichkoto ime
    if username.lower() in password.lower():
        problems.append("Лозинката не смее да го содржи корисничкото име.")

    return problems

class LoginLimiter:
    """TODO 7: заклучување на корисник по 5 последователни грешни обиди, 60 секунди.

    is_locked(u)        → True ако корисникот е тековно заклучен
    record_failure(u)   → запиши грешен обид (при 5-тиот се заклучува)
    record_success(u)   → успешна најава го брише бројачот
    Заклучувањето истекува по lock_seconds. Времето го добивате од self.now().
    """

    def __init__(self, max_attempts: int = 5, lock_seconds: int = 60, now=time.monotonic):
        self.max_attempts = max_attempts
        self.lock_seconds = lock_seconds
        self.now = now             # функција што враќа „сега“ во секунди (тестовите ја менуваат)
        # TODO: додадете што ви треба (на пр. речник по корисник)

    def is_locked(self, username: str) -> bool:
        return False

    def record_failure(self, username: str) -> None:
        pass

    def record_success(self, username: str) -> None:
        pass
