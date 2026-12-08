"""
ATTACK 1 — украдена база.      python attack.py          (ја користи leaks/<вашиот_индекс>.json)
                               python attack.py leaks/<друга_база>.json

Прво направете ја вашата база:   python make_leak.py      (индексот е во config.py)

Датотеката има корисници со salt и хеш, направени вака:
    hash = SHA-256( bytes.fromhex(salt) + лозинка.encode() ), запишан како hex
Целта е со речникот (wordlist.txt) да дознаете што повеќе лозинки.

Вие пишувате САМО sha256_hash() и crack(). Останатото е готово.
"""
import hashlib
import json
import sys
import time
from pathlib import Path
import hmac


def load_leak(path: str) -> dict:
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_words() -> list[str]:
    text = Path(__file__).with_name("wordlist.txt").read_text(encoding="utf-8")
    return [w.strip() for w in text.splitlines() if w.strip()]


def sha256_hash(salt_hex: str, password: str) -> str:
    """TODO A: пресметај го хешот како што е опишано погоре (врати hex стринг)."""
    #raise NotImplementedError("TODO A: пополнете sha256_hash во attack.py")
    salt=bytes.fromhex(salt_hex)
    return hashlib.sha256(salt+password.encode()).hexdigest()    


def crack(users: list[dict], words: list[str]) -> tuple[dict, int]:
    """TODO B: за секој корисник пробајте ги зборовите од речникот.

    Врати (cracked, tried):
      cracked = {username: лозинка} за пробиените корисници
      tried   = колку хешови сте пресметале вкупно

    БОНУС (TODO C): пробајте и едноставни мутации на зборовите:
      Голема прва буква, и додавање на '1' или '123' на крајот.
    """
    #raise NotImplementedError("TODO B: пополнете crack во attack.py")
    cracked = {}
    tried = 0
    for user in users:
        username = user["username"]
        salt=user["salt"]
        stored_hash=user["hash"]
        for word in words:
            digest=sha256_hash(salt, word)  #go zima saltot na userot i zborot od rechnikot, pravi nov hesh
            tried+=1                        #zgolemuva brojot na obidi za plus 1

            if hmac.compare_digest(digest, stored_hash):    
            #sporeduva noviot hash od rechnikot so stariot hesh na userot, ako se isti ja probil lozinkata
                cracked[username]=word
                break

    return cracked, tried


def main() -> None:
    if len(sys.argv) == 2:
        path = sys.argv[1]
    elif len(sys.argv) == 1:
        from config import INDEX
        path = f"leaks/{INDEX}.json"
    else:
        sys.exit("користење: python attack.py [leaks/<индекс>.json]")
    leak = load_leak(path)
    users, words = leak["users"], load_words()

    t = time.perf_counter()
    cracked, tried = crack(users, words)
    dt = time.perf_counter() - t

    print(f"Корисници: {len(users)} · пробиени: {len(cracked)} · хешови: {tried:,} · "
          f"време: {dt:.3f} s · {tried / dt:,.0f} хеш/s")
    for username, password in cracked.items():
        print(f"  {username:12} → {password}")
    with open("cracked.json", "w", encoding="utf-8") as f:
        json.dump(cracked, f, ensure_ascii=False, indent=2)
    print("\nNeprobieni korisnici:")

    for user in users:
        if user["username"] not in cracked:
            print(user["username"])

    print("\nЗапишано во cracked.json")


if __name__ == "__main__":
    main()
