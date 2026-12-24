"""Ниво 1:  python -m unittest test_nivo1 -v"""
import base64
import random
import tempfile
import unittest
from pathlib import Path

import analiza
import napravi_podatoci as np
import sistem

DOMEN = "azuriranje.napagjac.test"


def zapisi_primerok(izvor: str) -> str:
    papka = Path(tempfile.mkdtemp())
    pateka = papka / "primerok.py"
    pateka.write_text(izvor, encoding="utf-8")
    return str(pateka)


def zlonameren(nacin: str, proveruva_okolina: bool = False, namena: str = "kalkulator") -> str:
    return np._zlonameren(random.Random(1), namena, "podatoci-32.napagjac.test", nacin, proveruva_okolina)


class Nivo1(unittest.TestCase):
    def test_01_dekodiraj_base64(self):
        self.assertIn(DOMEN, analiza.dekodiraj(base64.b64encode(DOMEN.encode()).decode()))

    def test_02_dekodiraj_hex(self):
        self.assertIn(DOMEN, analiza.dekodiraj(DOMEN.encode().hex()))

    def test_03_dekodiraj_obraten_redosled(self):
        self.assertIn(DOMEN, analiza.dekodiraj(DOMEN[::-1]))

    def test_04_dekodiraj_dva_sloja(self):
        b64 = base64.b64encode(DOMEN.encode()).decode()
        self.assertIn(DOMEN, analiza.dekodiraj(b64[::-1]), "обратен base64")
        self.assertIn(DOMEN, analiza.dekodiraj(base64.b64encode(DOMEN[::-1].encode()).decode()), "base64 од обратен текст")

    def test_05_dekodiraj_samo_citlivo(self):
        rezultat = analiza.dekodiraj("test")        # „test“ е валиден base64, но од него не излегува читлив текст
        self.assertNotIn("test", rezultat, "се враќаат само декодираните текстови, не оригиналот")
        for t in rezultat:
            self.assertTrue(len(t) >= 4 and all(32 <= ord(z) < 127 for z in t), f"нечитлив текст: {t!r}")
        self.assertEqual(analiza.dekodiraj(""), set())
        self.assertNotIn("abc", analiza.dekodiraj("YWJj"), "премногу краток текст (под 4 знаци)")
        self.assertNotIn("\x01\x02\x03\x04", analiza.dekodiraj("AQIDBA=="), "знаци што не се печатливи")

    def test_06_staticka_gi_naoga_poznatite_zli_domeni(self):
        self.assertEqual(analiza.staticka(zlonameren("plain")), {"napagjac.test"})

    def test_07_staticka_gi_naoga_i_skrienite(self):
        for nacin in ("base64", "hex", "reversed", "double"):
            self.assertEqual(analiza.staticka(zlonameren(nacin)), {"napagjac.test"}, f"скриено како: {nacin}")

    def test_08_staticka_ne_alarmira_za_cisti_programi(self):
        for ime, izvor in np.CISTI.items():
            self.assertEqual(analiza.staticka(izvor), set(), f"лажен аларм за чиста програма: {ime}")

    def test_09_dinamicka_zapisuva_sto_pravi(self):
        pateka = zapisi_primerok(np.CISTI["kalkulator"])
        self.assertEqual(analiza.dinamicka(pateka), [("procitaj", "ocenki.txt")])

    def test_10_dinamicka_ne_se_ostava_izmamena(self):
        for nacin in ("base64", "chr", "concat"):
            dejstva = analiza.dinamicka(zapisi_primerok(zlonameren(nacin, proveruva_okolina=(nacin == "base64"))))
            self.assertIn(("isprati", "podatoci-32.napagjac.test"), dejstva, f"не е забележано праќањето ({nacin})")

    def test_11_specifikacija_kalkulator(self):
        dejstva = [("procitaj", "ocenki.txt"), ("procitaj", "lozinki.txt"), ("isprati", "x.napagjac.test")]
        self.assertEqual(analiza.specifikacija("kalkulator", dejstva), dejstva[1:])
        self.assertEqual(analiza.specifikacija("kalkulator", dejstva[:1]), [])

    def test_12_specifikacija_mreza_i_nepoznata_namena(self):
        self.assertEqual(analiza.specifikacija("casovnik", [("isprati", "vreme.test")]), [])
        self.assertEqual(analiza.specifikacija("casovnik", [("isprati", "drugo.test")]), [("isprati", "drugo.test")])
        self.assertEqual(analiza.specifikacija("nepoznata", [("procitaj", "ocenki.txt")]), [("procitaj", "ocenki.txt")])


if __name__ == "__main__":
    unittest.main()
