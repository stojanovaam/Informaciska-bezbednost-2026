"""
Овој дел не го менувајте: ги чита редовите од дневниците и ги претвора во записи.

access.log (веб сервер):
    192.168.1.23 - ana [07/Dec/2026:10:15:32 +0000] "GET /search?q=ids HTTP/1.1" 200 512
auth.log (најави):
    2026-12-07T10:15:32 ip=10.0.0.5 korisnik=ana rezultat=NEUSPEH
"""
import re
from dataclasses import dataclass
from datetime import datetime, timezone


@dataclass(frozen=True)
class Zapis:
    """Едно барање од access.log."""
    red: int                # реден број на редот во датотеката (од 1)
    ip: str
    korisnik: str
    vreme: datetime
    metod: str
    pateka: str             # патека со параметрите, онака како што е запишана (кодирана)
    status: int


@dataclass(frozen=True)
class Najava:
    """Еден обид за најава од auth.log."""
    vreme: datetime
    ip: str
    korisnik: str
    uspeh: bool


_ACCESS = re.compile(
    r'^(?P<ip>\S+) \S+ (?P<korisnik>\S+) \[(?P<vreme>[^\]]+)\] '
    r'"(?P<metod>[A-Z]+) (?P<pateka>[^"]*?) HTTP/[0-9.]+" (?P<status>\d{3}) \S+$'
)
_AUTH = re.compile(r"^(?P<vreme>\S+) ip=(?P<ip>\S+) korisnik=(?P<korisnik>\S+) rezultat=(?P<rez>USPEH|NEUSPEH)$")


def parsiraj_access(redovi) -> list[Zapis]:
    zapisi = []
    for br, red in enumerate(redovi, start=1):
        m = _ACCESS.match(red.rstrip("\n"))
        if not m:
            raise ValueError(f"неправилен ред {br} во access.log: {red!r}")
        zapisi.append(Zapis(
            red=br, ip=m["ip"], korisnik=m["korisnik"],
            vreme=datetime.strptime(m["vreme"], "%d/%b/%Y:%H:%M:%S %z"),
            metod=m["metod"], pateka=m["pateka"], status=int(m["status"]),
        ))
    return zapisi


def parsiraj_auth(redovi) -> list[Najava]:
    najavi = []
    for br, red in enumerate(redovi, start=1):
        m = _AUTH.match(red.rstrip("\n"))
        if not m:
            raise ValueError(f"неправилен ред {br} во auth.log: {red!r}")
        najavi.append(Najava(
            vreme=datetime.fromisoformat(m["vreme"]).replace(tzinfo=timezone.utc),
            ip=m["ip"], korisnik=m["korisnik"], uspeh=m["rez"] == "USPEH",
        ))
    return najavi


def vcitaj_access(pateka) -> list[Zapis]:
    with open(pateka, encoding="utf-8") as f:
        return parsiraj_access(f)


def vcitaj_auth(pateka) -> list[Najava]:
    with open(pateka, encoding="utf-8") as f:
        return parsiraj_auth(f)
