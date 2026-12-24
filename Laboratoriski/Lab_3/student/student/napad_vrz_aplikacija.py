"""
Овој дел не го менувајте: вашиот IDS и IPS врз апликација за најава.

    pip install -r requirements.txt        (еднаш; само оваа скрипта има потреба од пакетите)
    python napad_vrz_aplikacija.py         (по решени Ниво 2 и Ниво 3)

1. Прави корисници во апликацијата од папката aplikacija/ и симулира еден работен ден со напади:
   брз напад врз admin, една честа лозинка пробана врз многу корисници (password spraying) и бавен напад.
2. Секој обид за најава се запишува во logs/aplikacija/auth.log, во истиот формат како на Ниво 2.
3. Вашиот anomaly детектор го чита тој дневник.
4. Истите обиди се пуштаат повторно, а вашиот IPS стои пред апликацијата.
"""
import os
import random
import secrets
import sys
import tempfile
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).parent
sys.path.insert(0, str(ROOT / "aplikacija"))
_privremena = tempfile.TemporaryDirectory()
os.environ["AUTH_DB"] = os.path.join(_privremena.name, "korisnici.json")
os.environ["MFA_KEY"] = secrets.token_hex(32)

try:
    import auth
    import najava
    import totp
except ImportError as e:
    sys.exit(f"Недостасува пакет ({e.name}). Пуштете: pip install -r requirements.txt")

import anomalija
import dnevnik
import ips

KORISNICI = ["ana", "marko", "ivana", "petar", "sara", "dimitar", "elena", "nikola", "marija", "stefan",
             "jovana", "filip", "katerina", "aleksandar", "tamara", "goran", "biljana", "darko", "vesna", "igor",
             "admin"]
SLABA = "Leto2026!!"                 # ја исполнува политиката, но напаѓачот ја погодува
POCETOK = datetime(2026, 12, 7, 8, 0, 0, tzinfo=timezone.utc)
BRZ, SPREJ, BAVEN = "203.0.113.50", "203.0.113.77", "198.51.100.23"
NAPAGJACI = {BRZ, SPREJ, BAVEN}


def lozinka_na(korisnik: str, slab: str) -> str:
    return SLABA if korisnik == slab else f"Silna-Lozinka-{KORISNICI.index(korisnik):02d}-xK"


def ip_na(korisnik: str) -> str:
    return f"192.168.1.{10 + KORISNICI.index(korisnik)}"


def obicen_den(gen: random.Random, den: datetime, slab: str) -> list[tuple]:
    """(време, ip, корисник, лозинка, дали лозинката е точна): обични најави со по некое грешење."""
    obidi = []
    for k in KORISNICI[:-1]:
        for _ in range(2):
            obidi.append((den + timedelta(seconds=gen.randrange(8 * 3600)), ip_na(k), k, lozinka_na(k, slab), True))
    parovi = gen.sample([(k, cas) for k in KORISNICI[:-1] for cas in range(8)], 12)
    for i, (k, cas) in enumerate(parovi):
        t = den + timedelta(seconds=cas * 3600 + 60 * gen.randrange(1, 55))
        for obid in range(2 if i < 3 else 1):
            obidi.append((t + timedelta(seconds=8 * obid), ip_na(k), k, "pogreshno-vpisana", False))
        obidi.append((t + timedelta(seconds=25), ip_na(k), k, lozinka_na(k, slab), True))
    return obidi


def napadi(slab: str) -> list[tuple]:
    obidi = []
    for i in range(40):                                   # брз напад врз admin
        obidi.append((POCETOK + timedelta(seconds=3600 + 2 * i), BRZ, "admin", f"obid-{i:04d}-admin", False))
    redosled = [k for k in KORISNICI if k != slab]
    redosled.insert(len(redosled) - 2, slab)              # слабата лозинка е кај корисник кон крајот
    for i, k in enumerate(redosled):                      # една лозинка врз многу корисници
        obidi.append((POCETOK + timedelta(seconds=2 * 3600 + 70 * i), SPREJ, k, SLABA, k == slab))
    for i in range(40):                                   # бавен напад врз admin
        obidi.append((POCETOK + timedelta(seconds=4 * 3600 + 150 * i), BAVEN, "admin", f"bavno-{i:04d}", False))
    return obidi


class Aplikacija:
    """Апликацијата со свои корисници и свој симулиран часовник."""

    def __init__(self, slab: str):
        self.sega = [0.0]
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        najava.limiter = auth.LoginLimiter(now=lambda: self.sega[0])
        t = POCETOK.timestamp() - 3600
        for k in KORISNICI:
            podatoci = najava.register_start(k, lozinka_na(k, slab))
            assert podatoci and najava.register_confirm(k, totp.totp_at(podatoci["secret"], t), now=t)

    def obidi_se(self, vreme: datetime, korisnik: str, vnesena_lozinka: str) -> bool:
        self.sega[0] = vreme.timestamp()
        return najava.login_password(korisnik, vnesena_lozinka) is not None


def red(vreme: datetime, ip: str, korisnik: str, uspeh: bool) -> str:
    return (f"{vreme.replace(tzinfo=None).isoformat()} ip={ip} korisnik={korisnik} "
            f"rezultat={'USPEH' if uspeh else 'NEUSPEH'}")


def main() -> None:
    gen = random.Random(2026)
    slab = gen.choice(KORISNICI[:-1])
    trening = obicen_den(gen, POCETOK - timedelta(days=1), slab)
    den = sorted(obicen_den(gen, POCETOK, slab) + napadi(slab))
    papka = ROOT / "logs" / "aplikacija"
    papka.mkdir(parents=True, exist_ok=True)

    print("Правам корисници и ги пуштам најавите (без IPS)...")
    aplikacija = Aplikacija(slab)
    redovi, uspesni_najavi, obidi_napad = [], [], 0
    for vreme, ip, k, vnesena_lozinka, _ in den:
        uspeh = aplikacija.obidi_se(vreme, k, vnesena_lozinka)
        redovi.append(red(vreme, ip, k, uspeh))
        if ip in NAPAGJACI:
            obidi_napad += 1
            if uspeh:
                uspesni_najavi.append(k)
    (papka / "auth.log").write_text("\n".join(redovi) + "\n", encoding="utf-8")
    (papka / "auth_trening.log").write_text(
        "\n".join(red(v, ip, k, tocna) for v, ip, k, _, tocna in sorted(trening)) + "\n", encoding="utf-8")
    print(f"  обиди на напаѓачите што стигнале до апликацијата: {obidi_napad}")
    print(f"  успешни најави на напаѓачите: {len(uspesni_najavi)} {uspesni_najavi}")
    print("  (заклучувањето брои по корисник, па една лозинка врз многу корисници поминува)\n")

    print("Вашиот anomaly детектор врз дневникот на апликацијата:")
    t_log = dnevnik.vcitaj_auth(papka / "auth_trening.log")
    najavi = dnevnik.vcitaj_auth(papka / "auth.log")
    for kluc, prozorec in (("ip", 60), ("ip", 3600), ("korisnik", 600)):
        p = anomalija.prag(anomalija.broj_neuspesi(t_log, kluc, prozorec).values())
        print(f"  по {kluc:8} · прозорец {prozorec:4} s · праг {p:5.2f} → "
              f"{sorted(anomalija.somnitelni(najavi, kluc, prozorec, p))}")

    print("\nИстиот ден, со вашиот IPS пред апликацијата...")
    prag_ip = anomalija.prag(anomalija.broj_neuspesi(t_log, "ip", 3600).values())
    neuspesi: dict = {}
    tekoven = {}

    def otkrij(_pateka: str) -> set:
        skoreshni = [t for t in neuspesi.get(tekoven["ip"], []) if tekoven["t"] - t < 3600]
        return {"ANOMALIJA"} if len(skoreshni) > prag_ip else set()

    sistem = ips.IPS(otkrij, doverlivi=(), traenje=3600)
    aplikacija = Aplikacija(slab)
    stignale, uspesni_najavi, frleni_obicni = 0, [], 0
    for br, (vreme, ip, k, vnesena_lozinka, _) in enumerate(den, start=1):
        tekoven.update(ip=ip, t=vreme.timestamp())
        if sistem.obraboti(dnevnik.Zapis(br, ip, k, vreme, "POST", "/login", 200)) == "FRLI":
            frleni_obicni += ip not in NAPAGJACI
            continue
        uspeh = aplikacija.obidi_se(vreme, k, vnesena_lozinka)
        if not uspeh:
            neuspesi.setdefault(ip, []).append(vreme.timestamp())
        if ip in NAPAGJACI:
            stignale += 1
            if uspeh:
                uspesni_najavi.append(k)
    print(f"  обиди на напаѓачите што стигнале до апликацијата: {stignale} (без IPS: {obidi_napad})")
    print(f"  успешни најави на напаѓачите: {len(uspesni_najavi)} {uspesni_najavi}")
    print(f"  фрлени обиди на обичните корисници: {frleni_obicni}")


if __name__ == "__main__":
    try:
        main()
    except NotImplementedError as e:
        sys.exit(f"Прво решете ги Ниво 2 и Ниво 3: {e}")
