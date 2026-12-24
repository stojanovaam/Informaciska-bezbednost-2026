"""
НИВО 3 (Б) — HIDS: проверка на интегритет на датотеки.        Тест: python -m unittest test_nivo3 -v

TODO 8: трите функции.
"""
import hashlib
import hmac
import json
from pathlib import Path


def snimka(papka) -> dict:
    """Речник {релативна_патека: SHA-256 на содржината како hex} за сите датотеки во папката
    и потпапките. Патеките пишувајте ги со / (Path.as_posix())."""
    papka = Path(papka)
    rezultat = {}
    for p in papka.rglob("*"):
        if p.is_file():
            rezultat[p.relative_to(papka).as_posix()]=hashlib.sha256(p.read_bytes()).hexdigest()
    return rezultat

def zaveri(snimka_: dict, kluc: bytes) -> str:
    """HMAC-SHA256 (hex) над снимката. Пред тоа снимката претворете ја во бајти на ист начин секогаш:
    json.dumps(..., sort_keys=True, separators=(",", ":")), па редоследот на клучевите не влијае."""
    bajti = json.dumps(snimka_, sort_keys=True, separators=(",",":")).encode("utf-8")
    return hmac.new(kluc, bajti, hashlib.sha256).hexdigest()

def proveri(papka, stara: dict, oznaka: str, kluc: bytes) -> dict:
    """Споредете ја папката со старата снимка. Вратете речник:
        {"falsifikuvana": bool, "izmeneti": [...], "novi": [...], "otstraneti": [...]}
    Прво проверете дека oznaka е точна за стара (hmac.compare_digest). Ако не е:
    "falsifikuvana" е True, а трите листи се празни. Листите се подредени по азбука."""
    if not hmac.compare_digest(zaveri(stara, kluc), oznaka):
        return {"falsifikuvana":True, "izmeneti":[], "novi":[], "otstraneti":[]}

    nova = snimka(papka)
    return {
        "falsifikuvana":False,
        "izmeneti": sorted(f for f in stara if f in nova and stara[f] != nova[f]),
        "novi": sorted(f for f in nova if f not in stara),
        "otstraneti": sorted(f for f in stara if f not in nova),
    }