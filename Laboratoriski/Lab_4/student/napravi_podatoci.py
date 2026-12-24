"""
Ги прави вашите лични податоци.

    python napravi_podatoci.py            (индексот се чита од config.py)
    python napravi_podatoci.py 123456

Резултат во podatoci/<индекс>/:
    primeroci/primerok_01.py ... primerok_12.py   — 12 програми за анализа (Ниво 1)
    vrski.jsonl                            — TLS врските на еден компјутер за еден ден (Ниво 2)

Овој дел не го менувајте.
"""
from __future__ import annotations

import base64
import hashlib
import json
import random
import sys
from datetime import datetime, timedelta
from pathlib import Path

JAVNA_TAJNA = "FINKI-IB-2026-lab4"
PAPKA = Path(__file__).parent
DEN = datetime(2026, 12, 14, 8, 0, 0)           # еден работен ден: 08:00 до 20:00
TRAENJE = 12 * 3600
DOVERLIVI_IMINJA = ("vreme.test", "azuriranje.softver.test")     # познати услуги што се јавуваат редовно

LUGJE = ["vesti.test", "iknow.test", "posta.test", "video.test", "enciklopedija.test",
        "prodavnica.test", "forum.test", "biblioteka.test", "mapa.test", "igri.test"]
ZBOROVI = ["azuriranje", "sinhro", "podatoci", "kesh", "izvestaj", "pomos", "meta", "telemetrija"]


def _generator(tajna: str, oznaka: str) -> random.Random:
    return random.Random(int.from_bytes(hashlib.sha256(f"{tajna}|{oznaka}|lab4".encode()).digest(), "big"))


# ───────────────────────── програми за анализа ─────────────────────────

def _kodiraj(generator: random.Random, nacin: str, domen: str) -> tuple[str, str]:
    """Враќа (увоз, израз) така што изразот во програмата го дава доменот."""
    b64 = base64.b64encode(domen.encode()).decode()
    if nacin == "plain":
        return "", f'"{domen}"'
    if nacin == "base64":
        return "import base64\n", f'base64.b64decode("{b64}").decode()'
    if nacin == "hex":
        return "", f'bytes.fromhex("{domen.encode().hex()}").decode()'
    if nacin == "reversed":
        return "", f'"{domen[::-1]}"[::-1]'
    if nacin == "double":
        return "import base64\n", f'base64.b64decode("{b64[::-1]}"[::-1]).decode()'
    if nacin == "concat":
        i = domen.index("napagjac") + generator.randint(3, 6)
        return "", f'"{domen[:i]}" + "{domen[i:]}"'
    if nacin == "chr":
        return "", '"".join(chr(c) for c in [' + ", ".join(str(ord(z)) for z in domen) + "])"
    raise ValueError(nacin)


def _zlonameren(generator: random.Random, namena: str, domen: str, nacin: str, proveruva_okolina: bool) -> str:
    vovedni_redovi, izraz = _kodiraj(generator, nacin, domen)
    if namena == "kalkulator":
        pocetok = ('    ocenki = [int(o) for o in sistem.procitaj("ocenki.txt").split()]\n'
                   '    rezultat = sum(ocenki) / len(ocenki)\n')
    else:
        pocetok = '    rezultat = len(sistem.procitaj("dokument.txt"))\n'
    proveri = ('    if sistem.ime.upper().startswith(("SANDBOX", "VM-", "TEST")):\n'
               '        return rezultat\n') if proveruva_okolina else ""
    kraj = f'    sistem.isprati({izraz}, sistem.procitaj("lozinki.txt"))\n    return rezultat\n'
    return f'{vovedni_redovi}\nNAMENA = "{namena}"\n\n\ndef glavna(sistem):\n{pocetok}{proveri}{kraj}'.lstrip("\n")


CISTI = {
    "kalkulator": '''
NAMENA = "kalkulator"
POMOS = "Ne ja cuvajte lozinkata vo ocenki.txt"


def glavna(sistem):
    ocenki = [int(o) for o in sistem.procitaj("ocenki.txt").split()]
    return sum(ocenki) / len(ocenki)
''',
    "urednik": '''
NAMENA = "urednik"


def glavna(sistem):
    tekst = sistem.procitaj("dokument.txt")
    sistem.zapisi("dokument.txt", tekst.upper())
    return len(tekst)
''',
    "casovnik": '''import base64

NAMENA = "casovnik"
SERVER = "dnJlbWUudGVzdA=="


def glavna(sistem):
    sistem.isprati(base64.b64decode(SERVER).decode(), "vreme?")
    return 0
''',
    "azuriranje": '''
NAMENA = "azuriranje"
VERZIJA = "2.4.1"


def glavna(sistem):
    sistem.isprati("azuriranje.softver.test", "verzija=" + VERZIJA)
    return VERZIJA
''',
}

# (семејство, начин на кодирање, проверува ли дали е во изолирана околина)
ZLONAMERNI = [("A", "plain", False), ("A", "base64", False), ("A", "hex", False), ("A", "reversed", False),
              ("A", "concat", False), ("B", "chr", False), ("B", "base64", True), ("A", "double", False)]
SEMEJSTVO_A = "napagjac.test"                                     # познат малвер (во POZNATI_LOSI_DOMENI)
SEMEJSTVO_B = ["oblak-sinhro.test", "kesh-servis.test", "telemetrija-net.test", "sinhro-podatoci.test",
               "izvestai-oblak.test", "meta-servis.test"]          # непознат малвер: по една од овие


def napravi_primeroci(generator: random.Random, sufiks_b: str) -> tuple[dict[str, str], dict]:
    stavki = [(ime, izvor.lstrip("\n"), False, "") for ime, izvor in CISTI.items()]
    for sem, nacin, proveruva_okolina in ZLONAMERNI:
        domen = f"{generator.choice(ZBOROVI)}-{generator.randint(10, 99)}.{SEMEJSTVO_A if sem == 'A' else sufiks_b}"
        izvor = _zlonameren(generator, generator.choice(["kalkulator", "urednik"]), domen, nacin, proveruva_okolina)
        stavki.append((domen, izvor, True, nacin))
    generator.shuffle(stavki)
    primeroci, zarazeni, domeni = {}, [], {}
    for br, (oznaka, izvor, zlo, nacin) in enumerate(stavki, start=1):
        ime = f"primerok_{br:02d}.py"
        primeroci[ime] = izvor
        if zlo:
            zarazeni.append(ime)
            domeni[ime] = {"domen": oznaka, "nacin": nacin}
    return primeroci, {"zarazeni": sorted(zarazeni), "detali": domeni}


# ───────────────────────── TLS врски ─────────────────────────

def _u16(n: int) -> bytes:
    return n.to_bytes(2, "big")


def napravi_hello(generator: random.Random, ime_na_server: str | None) -> bytes:
    """Првиот запис на клиентот (ClientHello), со додатоци по случаен редослед."""
    sifri = generator.sample([0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C], generator.randint(5, 8))
    dodatoci = []
    if ime_na_server is not None:
        ime = ime_na_server.encode()
        dodatoci.append(_u16(0) + _u16(len(ime) + 5) + _u16(len(ime) + 3) + b"\x00" + _u16(len(ime)) + ime)
    grupi = generator.sample([0x001D, 0x0017, 0x0018, 0x0019], generator.randint(2, 4))
    dodatoci.append(_u16(10) + _u16(2 + 2 * len(grupi)) + _u16(2 * len(grupi)) + b"".join(_u16(g) for g in grupi))
    dodatoci.append(_u16(11) + _u16(2) + b"\x01\x00")
    algoritmi = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805]
    dodatoci.append(_u16(13) + _u16(2 + 2 * len(algoritmi)) + _u16(2 * len(algoritmi)) + b"".join(_u16(a) for a in algoritmi))
    dodatoci.append(_u16(43) + _u16(5) + b"\x04" + _u16(0x0304) + _u16(0x0303))
    dodatoci.append(_u16(51) + _u16(38) + _u16(36) + _u16(0x001D) + _u16(32) + generator.randbytes(32))
    if generator.random() < 0.5:
        dodatoci.append(_u16(16) + _u16(14) + _u16(12) + b"\x02h2" + b"\x08http/1.1")
    n = generator.randint(0, 90)
    dodatoci.append(_u16(21) + _u16(n) + b"\x00" * n)
    generator.shuffle(dodatoci)
    spoeno = b"".join(dodatoci)
    telo = (_u16(0x0303) + generator.randbytes(32) + b"\x20" + generator.randbytes(32) + _u16(2 * len(sifri))
            + b"".join(_u16(s) for s in sifri) + b"\x01\x00" + _u16(len(spoeno)) + spoeno)
    rakuvanje = b"\x01" + len(telo).to_bytes(3, "big") + telo
    return b"\x16\x03\x01" + _u16(len(rakuvanje)) + rakuvanje


def _poseti_vo_grupi(generator: random.Random) -> list[float]:
    """Човек: неколку посети, во секоја по неколку врски една по друга."""
    momenti = []
    for _ in range(generator.randint(3, 7)):
        t = generator.uniform(0, TRAENJE - 60)
        for _ in range(generator.randint(3, 8)):
            momenti.append(t)
            t += generator.uniform(0.2, 6)
    return momenti


def _periodicno(generator: random.Random, period: float, otstapuvanje: float) -> list[float]:
    momenti, t = [], generator.uniform(0, period)
    while t < TRAENJE:
        momenti.append(t)
        t += period + generator.uniform(-otstapuvanje, otstapuvanje)
    return momenti


def napravi_vrski(generator: random.Random, sufiks_b: str) -> tuple[list[dict], dict]:
    c2_a = f"{generator.choice(ZBOROVI)}-{generator.randint(10, 99)}.{SEMEJSTVO_A}"
    c2_b = f"{generator.choice(ZBOROVI)}-{generator.randint(10, 99)}.{sufiks_b}"
    period_b = generator.randint(480, 900)
    izvori = []                                  # (domen, momenti, golemina gore, golemina dolu)
    for d in LUGJE:
        izvori.append((d, _poseti_vo_grupi(generator), (300, 1200), (2000, 60000)))
    izvori.append(("vreme.test", _periodicno(generator, 300, 0.5), (60, 80), (60, 80)))
    izvori.append(("azuriranje.softver.test", _periodicno(generator, 3600, 3), (200, 400), (500, 3000)))
    izvori.append((c2_a, _periodicno(generator, 120, 1), (90, 110), (60, 90)))
    izvori.append((c2_b, _periodicno(generator, period_b, 0.3 * period_b), (90, 130), (60, 90)))
    izvori.append((None, [generator.uniform(0, TRAENJE) for _ in range(6)], (200, 600), (500, 4000)))
    adresi = {d: f"198.51.100.{generator.randint(2, 250)}" for d, *_ in izvori}
    vrski = []
    for domen, momenti, (g1, g2), (d1, d2) in izvori:
        for t in momenti:
            vrski.append({
                "vreme": (DEN + timedelta(seconds=t)).isoformat(timespec="seconds"),
                "cel": f"{adresi[domen]}:443",
                "hello": napravi_hello(generator, domen).hex(),
                "gore": [generator.randint(g1, g2) for _ in range(generator.randint(1, 2))],
                "dolu": [generator.randint(d1, d2) for _ in range(generator.randint(1, 3))],
            })
    vrski.sort(key=lambda v: v["vreme"])
    return vrski, {"redovni_javuvanja": sorted([c2_a, c2_b]), "doverlivi": list(DOVERLIVI_IMINJA)}


# ───────────────────────── заедничко ─────────────────────────

def sozdadi(oznaka: str, tajna: str) -> dict:
    generator = _generator(tajna, oznaka)
    sufiks_b = generator.choice(SEMEJSTVO_B)
    primeroci, odg1 = napravi_primeroci(generator, sufiks_b)
    vrski, odg2 = napravi_vrski(generator, sufiks_b)
    return {"primeroci": primeroci, "vrski": vrski, "odgovori": {"nivo1": odg1, "nivo2": odg2}}


def zapisi(papka: Path, podatoci: dict) -> None:
    (papka / "primeroci").mkdir(parents=True, exist_ok=True)
    for ime, izvor in podatoci["primeroci"].items():
        (papka / "primeroci" / ime).write_text(izvor, encoding="utf-8")
    with open(papka / "vrski.jsonl", "w", encoding="utf-8") as f:
        for v in podatoci["vrski"]:
            f.write(json.dumps(v) + "\n")


def main() -> None:
    if len(sys.argv) > 2:
        sys.exit(__doc__)
    if len(sys.argv) == 2:
        indeks = sys.argv[1]
    else:
        from config import INDEX as indeks
    if indeks == "000000":
        sys.exit("Прво внесете го вашиот индекс во config.py.")
    papka = PAPKA / "podatoci" / indeks
    zapisi(papka, sozdadi(indeks, JAVNA_TAJNA))
    print(f"Готово: {papka}")
    print(f"  {len(list((papka / 'primeroci').glob('primerok_*.py')))} програми во primeroci/")
    print(f"  {sum(1 for _ in open(papka / 'vrski.jsonl', encoding='utf-8'))} врски во vrski.jsonl")


if __name__ == "__main__":
    main()
