"""
Овој дел не го менувајте: ги пушта вашите функции врз вашите лични податоци.

    python napravi_podatoci.py      (прво: ги прави податоците во podatoci/<индекс>/)
    python app.py nivo1             анализа на програми          → rezultat_nivo1.json
    python app.py nivo2             шифриран сообраќај (TLS)     → rezultat_nivo2.json
    python app.py nivo3             сертификати, SSH и IPsec     (само се покажува)

Може и со друга папка со податоци:   python app.py nivo1 <папка>
"""
import json
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

import sistem
import snimka
from napravi_podatoci import DOVERLIVI_IMINJA

PAPKA = Path(__file__).parent


def nivo1(papka: Path) -> dict:
    import analiza

    zarazeni = []
    print(f"{'програма':16} {'намена':11} {'статичка анализа':26} {'недозволени дејства'}")
    for pateka in sorted((papka / "primeroci").glob("primerok_*.py")):
        modul = sistem.vcitaj_primerok(pateka)
        potpisi = analiza.staticka(pateka.read_text(encoding="utf-8"))
        prekrsoci = analiza.specifikacija(modul.NAMENA, analiza.dinamicka(str(pateka)))
        zarazen = bool(potpisi or prekrsoci)
        if zarazen:
            zarazeni.append(pateka.name)
        print(f"{pateka.name:16} {modul.NAMENA:11} {', '.join(sorted(potpisi)) or '-':26} {len(prekrsoci)}"
              f"{'   ← ЗАРАЗЕНА' if zarazen else ''}")
    print(f"\nзаразени: {len(zarazeni)} од {len(list((papka / 'primeroci').glob('primerok_*.py')))}")
    return {"zarazeni": zarazeni}


def nivo2(papka: Path) -> dict:
    import tls

    vrski = snimka.vcitaj_vrski(papka / "vrski.jsonl")
    momenti, golemina, bez_ime = defaultdict(list), defaultdict(list), 0
    for v in vrski:
        zapisi = tls.zapisi(v.hello)
        ime = tls.ime_na_server(v.hello) if zapisi and zapisi[0][0] == 22 else None
        if ime is None:
            bez_ime += 1
            continue
        momenti[ime].append(v.vreme.timestamp())
        golemina[ime].append(sum(v.gore))
    print(f"врски: {len(vrski)} · имиња на сервери: {len(momenti)} · без име: {bez_ime}\n")
    print(f"{'име на серверот':34} {'врски':>6} {'нерамномерност':>15} {'просек нагоре (B)':>18}")
    for ime in sorted(momenti, key=lambda i: tls.neramnomernost(momenti[i])):
        n = tls.neramnomernost(momenti[ime])
        print(f"{ime:34} {len(momenti[ime]):6} {n:15.2f} {sum(golemina[ime]) / len(golemina[ime]):18.0f}"
              f"{'   (доверлива услуга)' if ime in DOVERLIVI_IMINJA else ''}")
    if tls.PRAG is None:
        sys.exit("\nСтавете број во PRAG во tls.py, според табелата погоре, па пуштете повторно.")
    somnitelni = sorted(tls.redovni_javuvanja(dict(momenti), set(DOVERLIVI_IMINJA), tls.PRAG))
    print(f"\nPRAG = {tls.PRAG} → сомнителни: {somnitelni}")
    return {"redovni_javuvanja": somnitelni}


def nivo3() -> None:
    import protokoli
    import sertifikati

    sega = datetime.now(timezone.utc)
    print("— Сертификати: врска кон banka.test —")
    for opis, lanec, doverlivi, ocekuvano in sertifikati.scenarija(sega):
        dobieno = protokoli.proveri_sertifikat(lanec, doverlivi, "banka.test", sega)
        print(f"{'✔' if dobieno == ocekuvano else '✘'} {opis:42} вашиот одговор: {dobieno}   (очекувано: {ocekuvano})")

    print("\n— SSH: известен домаќин —")
    kluc = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxNGYPWlOyr2ULDOpTiU+irFYnCjnjfUIQo2KgGIc2x"
    drug = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH5biL6dn6PfaMhSQ8mwfJsPn6Jwi2zFV/UtywvoS0JV"
    poznati = {}
    for ime, red in (("прва врска", kluc), ("втора врска", kluc), ("друг клуч", drug)):
        odgovor = protokoli.proveri_domakin(poznati, "server.test", protokoli.otpecatok(red))
        print(f"{ime:12} {protokoli.otpecatok(red)}  →  {odgovor}")
        if odgovor == "NOV":
            poznati["server.test"] = {protokoli.otpecatok(red)}          # TOFU: корисникот прифаќа

    print("\n— IPsec: прозорец против повторување (големина 8) —")
    prozorec = protokoli.Prozorec(8)
    for n in (1, 2, 3, 5, 4, 3, 20, 12, 13, 20):
        prifatena = prozorec.moze(n)
        if prifatena:
            prozorec.zapisi(n)
        print(f"пакет {n:2}: {'прифатен' if prifatena else 'отфрлен'}")


def main() -> None:
    if len(sys.argv) not in (2, 3) or sys.argv[1] not in ("nivo1", "nivo2", "nivo3"):
        sys.exit(__doc__)
    if sys.argv[1] == "nivo3":
        nivo3()
        return
    if len(sys.argv) == 3:
        papka = Path(sys.argv[2])
    else:
        from config import INDEX
        papka = PAPKA / "podatoci" / INDEX
    if not (papka / "vrski.jsonl").exists():
        sys.exit(f"Нема податоци во {papka}. Прво пуштете: python napravi_podatoci.py")
    rezultat = nivo1(papka) if sys.argv[1] == "nivo1" else nivo2(papka)
    ime = f"rezultat_{sys.argv[1]}.json"
    (PAPKA / ime).write_text(json.dumps(rezultat, ensure_ascii=False, indent=2), encoding="utf-8")
    print(f"Запишано во {ime}")


if __name__ == "__main__":
    main()
