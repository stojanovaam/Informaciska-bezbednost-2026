"""
Прави украдена база за пробивање.

    python make_leak.py            (индексот се чита од config.py)
    python make_leak.py 123456

Резултат: leaks/<индекс>.json — 12 корисници со salt и хеш: SHA-256( salt + лозинка ).
"""
import hashlib
import json
import random
import sys
from pathlib import Path

PUBLIC_SECRET = "FINKI-IB-2026-lab1"                

ROOT = Path(__file__).parent
WORDS = [w.strip() for w in (ROOT / "wordlist.txt").read_text(encoding="utf-8").splitlines() if w.strip()]
NAMES = ["ana", "marko", "ivana", "petar", "sara", "dimitar", "elena", "nikola", "marija",
         "stefan", "jovana", "filip", "katerina", "aleksandar", "tamara", "goran"]
ALPHA = "abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789"


def mutiraj(rng: random.Random, word: str) -> str:
    return rng.choice([word + "1", word + "123", word.capitalize() + "1", word.capitalize() + "123"])


def build(index: str, secret: str = PUBLIC_SECRET) -> tuple[dict, dict]:
    """Враќа (leak, answers). Истиот индекс и иста тајна даваат секогаш иста база."""
    seed = int(hashlib.sha256((secret + index).encode()).hexdigest(), 16)
    rng = random.Random(seed)
    names = rng.sample(NAMES, 11)
    izbrani = rng.sample(WORDS, 10)                       # 8 обични + 2 за мутирање
    obicni = izbrani[:8]
    mutirani = [mutiraj(rng, w) for w in izbrani[8:]]
    silni = ["".join(rng.choice(ALPHA) for _ in range(14)) for _ in range(2)]

    korisnici = [(index, obicni[0])]
    korisnici += list(zip(names[:7], obicni[1:]))
    korisnici += list(zip(names[7:9], mutirani))
    korisnici += list(zip(names[9:11], silni))
    rng.shuffle(korisnici)

    users, answers = [], {"obicni": {}, "mutirani": {}, "silni": []}
    for username, password in korisnici:
        salt = bytes(rng.getrandbits(8) for _ in range(16))
        users.append({
            "username": username,
            "salt": salt.hex(),
            "hash": hashlib.sha256(salt + password.encode()).hexdigest(),
        })
        if password in obicni:
            answers["obicni"][username] = password
        elif password in mutirani:
            answers["mutirani"][username] = password
        else:
            answers["silni"].append(username)
    leak = {
        "index": index,
        "format": "hash = SHA-256( bytes.fromhex(salt) + лозинка.encode() ), hex",
        "users": users,
    }
    return leak, answers


def main() -> None:
    if len(sys.argv) > 2:
        sys.exit("користење: python make_leak.py [индекс]")
    if len(sys.argv) == 2:
        index = sys.argv[1]
    else:
        from config import INDEX as index
    if index == "000000":
        sys.exit("Прво внесете го вашиот индекс во config.py (сега е 000000).")
    leak, _ = build(index)
    (ROOT / "leaks").mkdir(exist_ok=True)
    path = ROOT / "leaks" / f"{index}.json"
    path.write_text(json.dumps(leak, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Направено: {path}")
    print(f"Пробајте: python attack.py {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
