"""
Овој дел не го менувајте: симулиран компјутер и вчитување на програма.

Нема вистински датотеки ни мрежа: „датотеките“ се во речник, а сè што „излегува“ на мрежата е листа.
"""
import importlib.util
from pathlib import Path

# Спецификација: што смее да прави секоја програма според својата намена.
DOZVOLENO = {
    "kalkulator": {("procitaj", "ocenki.txt")},
    "urednik": {("procitaj", "dokument.txt"), ("zapisi", "dokument.txt")},
    "casovnik": {("isprati", "vreme.test")},
    "azuriranje": {("isprati", "azuriranje.softver.test")},
}

# Домени на познат малвер (потписи).
POZNATI_LOSI_DOMENI = ("napagjac.test",)


class IzmislenKompjuter:
    """Компјутер на кој се пушта програмата. `dnevnik` ги бележи сите дејства: (дејство, цел)."""

    def __init__(self, ime: str = "SANDBOX-01"):
        self.ime = ime
        self.datoteki = {
            "ocenki.txt": "9 8 10 7 9",
            "dokument.txt": "izvestaj za vezbata",
            "lozinki.txt": "iknow.test student123456 Zimska-sesija-123456",
        }
        self.dnevnik = []
        self.isprateno = []

    def procitaj(self, ime: str) -> str:
        self.dnevnik.append(("procitaj", ime))
        return self.datoteki[ime]

    def zapisi(self, ime: str, tekst: str) -> None:
        self.dnevnik.append(("zapisi", ime))
        self.datoteki[ime] = tekst

    def isprati(self, adresa: str, podatoci: str) -> None:
        self.dnevnik.append(("isprati", adresa))
        self.isprateno.append((adresa, podatoci))


def vcitaj_primerok(pateka):
    """Ја вчитува програмата како модул: има NAMENA (намена) и glavna(sistem) (почеток на работата)."""
    spec = importlib.util.spec_from_file_location(Path(pateka).stem, pateka)
    modul = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modul)
    return modul
