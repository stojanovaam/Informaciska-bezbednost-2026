"""
Прави „украдена“ табела со сесии за пробивање.

    python make_sessions.py            (индексот се чита од config.py)
    python make_sessions.py 123456

Резултат: logs/<индекс>.json — 10 сесии од еден стар сервер: корисник, време на најава
(заокружено на час) и SHA-256 од ID-то на сесијата. Самите ID-а не се во датотеката.
"""
import hashlib
import json
import random
import sys
from pathlib import Path

PUBLIC_SECRET = "FINKI-IB-2026-lab2"

ROOT = Path(__file__).parent
NAMES = ["ana", "marko", "ivana", "petar", "sara", "dimitar", "elena", "nikola", "marija",
         "stefan", "jovana", "filip", "katerina", "aleksandar", "tamara", "goran"]
BASE = 1_790_000_000                    # 21.09.2026 (UNIX секунди); времињата на најава се во следните 30 дена


def weak_sid(t: int) -> str:
    """Така стариот сервер ги правел ID-ата: генератор засеан со времето на најава."""
    return "%032x" % random.Random(t).getrandbits(128)


def build(index: str, secret: str = PUBLIC_SECRET) -> tuple[dict, dict]:
    """Враќа (табела, одговори). Истиот индекс и иста тајна даваат секогаш иста табела."""
    seed = int(hashlib.sha256((secret + index).encode()).hexdigest(), 16)
    rng = random.Random(seed)
    names = rng.sample(NAMES, 8)
    slabi = [index, "admin"] + names[:6]                  # ID со времето како seed: предвидливи
    silni = names[6:8]                                    # ID од вистински случаен извор: непредвидливи

    rows, answers, used = [], {"slabi": {}, "silni": []}, set()
    for username in slabi + silni:
        while True:
            t = BASE + rng.randrange(30 * 86400)
            if username in slabi:
                sid = weak_sid(t)
            else:
                sid = hashlib.sha256(f"{secret}|{index}|{username}|silen".encode()).hexdigest()[:32]
            if sid not in used:
                used.add(sid)
                break
        rows.append({
            "username": username,
            "created": t - t % 3600,                      # заокружено на час: 3600 можни секунди
            "sid_hash": hashlib.sha256(sid.encode()).hexdigest(),
        })
        if username in slabi:
            answers["slabi"][username] = sid
        else:
            answers["silni"].append(username)
    rng.shuffle(rows)
    log = {
        "index": index,
        "format": "sid_hash = SHA-256( sid.encode() ), hex; created = време на најава, заокружено на час (UNIX секунди)",
        "sessions": rows,
    }
    return log, answers


def main() -> None:
    if len(sys.argv) > 2:
        sys.exit("користење: python make_sessions.py [индекс]")
    if len(sys.argv) == 2:
        index = sys.argv[1]
    else:
        from config import INDEX as index
    if index == "000000":
        sys.exit("Прво внесете го вашиот индекс во config.py (сега е 000000).")
    log, _ = build(index)
    (ROOT / "logs").mkdir(exist_ok=True)
    path = ROOT / "logs" / f"{index}.json"
    path.write_text(json.dumps(log, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Направено: {path}")
    print(f"Пробајте: python attack.py {path.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
