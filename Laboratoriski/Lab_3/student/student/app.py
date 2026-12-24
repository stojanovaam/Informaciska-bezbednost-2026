"""
Овој дел не го менувајте: ги пушта вашите функции врз вашите лични дневници.

    python napravi_dnevnik.py      (прво: ги прави дневниците во logs/<индекс>/)
    python app.py nivo1            signature IDS врз access.log    → rezultat_nivo1.txt
    python app.py nivo2            anomaly IDS врз auth.log        → rezultat_nivo2.json
    python app.py nivo3            IPS врз access.log

Може и со друга папка со дневници:   python app.py nivo1 <папка>
"""
import json
import sys
from pathlib import Path

import dnevnik
from napravi_dnevnik import DOVERLIV_IP

ROOT = Path(__file__).parent

# трите детектори од Ниво 2: (име во резултатот, по што се брои, прозорец во секунди)
DETEKTORI = (("brutforce_ip", "ip", 60), ("bavni_ip", "ip", 3600), ("napadnati_korisnici", "korisnik", 600))


def nivo1(papka: Path) -> list[int]:
    import potpisi

    zapisi = dnevnik.vcitaj_access(papka / "access.log")
    alarmi = [(z, potpisi.otkrij(z.pateka)) for z in zapisi]
    alarmi = [(z, o) for z, o in alarmi if o]
    for z, oznaki in alarmi:
        print(f"ред {z.red:4}  {z.ip:15}  {', '.join(sorted(oznaki)):22}  {z.pateka[:70]}")
    print(f"\nбарања: {len(zapisi)} · аларми: {len(alarmi)}")
    return [z.red for z, _ in alarmi]


def nivo2(papka: Path) -> dict:
    import anomalija

    trening = dnevnik.vcitaj_auth(papka / "auth_trening.log")
    najavi = dnevnik.vcitaj_auth(papka / "auth.log")
    rezultat = {}
    for ime, kluc, prozorec in DETEKTORI:
        p = anomalija.prag(anomalija.broj_neuspesi(trening, kluc, prozorec).values())
        rezultat[ime] = sorted(anomalija.somnitelni(najavi, kluc, prozorec, p))
        print(f"по {kluc:8} · прозорец {prozorec:4} s · праг {p:5.2f} → {rezultat[ime]}")
    # бавните извори се оние што ги нашол долгиот прозорец, а не краткиот
    rezultat["bavni_ip"] = sorted(set(rezultat["bavni_ip"]) - set(rezultat["brutforce_ip"]))
    print("\nзаклучок:", json.dumps(rezultat, ensure_ascii=False))
    return rezultat


def nivo3(papka: Path) -> None:
    import ips
    import potpisi

    sistem = ips.IPS(potpisi.otkrij, doverlivi={DOVERLIV_IP}, traenje=600)
    frleni = [z for z in dnevnik.vcitaj_access(papka / "access.log") if sistem.obraboti(z) == "FRLI"]
    for z in frleni:
        print(f"FRLI  ред {z.red:4}  {z.vreme:%H:%M:%S}  {z.ip:15}  {z.pateka[:60]}")
    od_doverliv = sum(1 for z in frleni if z.ip == DOVERLIV_IP)
    print(f"\nфрлени барања: {len(frleni)} · од доверливиот сервер {DOVERLIV_IP}: {od_doverliv}")


def main() -> None:
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ("nivo1", "nivo2", "nivo3"):
        sys.exit(__doc__)
    if len(sys.argv) == 3:
        papka = Path(sys.argv[2])
    else:
        from config import INDEX
        papka = ROOT / "logs" / INDEX
    if not (papka / "access.log").exists():
        sys.exit(f"Нема дневници во {papka}. Прво пуштете: python napravi_dnevnik.py")
    if sys.argv[1] == "nivo1":
        redovi = nivo1(papka)
        (ROOT / "rezultat_nivo1.txt").write_text("".join(f"{r}\n" for r in redovi), encoding="utf-8")
        print("Запишано во rezultat_nivo1.txt")
    elif sys.argv[1] == "nivo2":
        (ROOT / "rezultat_nivo2.json").write_text(json.dumps(nivo2(papka), ensure_ascii=False, indent=2),
                                                  encoding="utf-8")
        print("Запишано во rezultat_nivo2.json")
    else:
        nivo3(papka)


if __name__ == "__main__":
    main()
