"""Ниво 3:  python -m unittest test_nivo3 -v"""
import hashlib
import tempfile
import unittest
from pathlib import Path

import dnevnik
import integritet
import ips

DNS = "10.0.0.53"
KLUC = b"kluc-sto-ne-e-na-nabljuduvaniot-kompjuter"


def lazni_potpisi(pateka):
    """Независно од вашите потписи: „напад“ е патека со зборот NAPAD."""
    return {"PROBA"} if "NAPAD" in pateka else set()


def baranje(sekunda, ip, pateka="/ok"):
    min_, sek = divmod(sekunda, 60)
    return dnevnik.parsiraj_access(
        [f'{ip} - - [07/Dec/2026:09:{min_:02d}:{sek:02d} +0000] "GET {pateka} HTTP/1.1" 200 10'])[0]


class Nivo3IPS(unittest.TestCase):
    def setUp(self):
        self.s = ips.IPS(lazni_potpisi, doverlivi={DNS}, traenje=300)

    def test_01_normalnoto_pominuva(self):
        self.assertEqual(self.s.obraboti(baranje(0, "1.1.1.1")), "PROPUSTI")

    def test_02_napadot_se_frla_i_izvorot_se_blokira(self):
        self.assertEqual(self.s.obraboti(baranje(0, "1.1.1.1", "/NAPAD")), "FRLI")
        self.assertEqual(self.s.obraboti(baranje(10, "1.1.1.1")), "FRLI")

    def test_03_blokadata_istekuva(self):
        self.s.obraboti(baranje(0, "1.1.1.1", "/NAPAD"))
        self.assertEqual(self.s.obraboti(baranje(299, "1.1.1.1")), "FRLI")
        self.assertEqual(self.s.obraboti(baranje(300, "1.1.1.1")), "PROPUSTI")

    def test_04_doverliv_izvor(self):
        self.assertEqual(self.s.obraboti(baranje(0, DNS, "/NAPAD")), "FRLI", "самото нападно барање се фрла")
        self.assertEqual(self.s.obraboti(baranje(5, DNS)), "PROPUSTI", "доверливиот не се блокира")

    def test_05_se_blokira_samo_izvorot(self):
        self.s.obraboti(baranje(0, "1.1.1.1", "/NAPAD"))
        self.assertEqual(self.s.obraboti(baranje(1, "2.2.2.2")), "PROPUSTI")


class Nivo3Integritet(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        for ime, tekst in {"etc/passwd": "root\n", "etc/ssh/sshd_config": "PermitRootLogin no\n",
                           "www/index.html": "<h1>ok</h1>\n"}.items():
            (self.d / ime).parent.mkdir(parents=True, exist_ok=True)
            (self.d / ime).write_text(tekst, encoding="utf-8")
        self.s = integritet.snimka(self.d)
        self.oznaka = integritet.zaveri(self.s, KLUC)

    def tearDown(self):
        self.tmp.cleanup()

    def test_06_snimka(self):
        self.assertEqual(set(self.s), {"etc/passwd", "etc/ssh/sshd_config", "www/index.html"})
        self.assertEqual(self.s["etc/passwd"], hashlib.sha256((self.d / "etc/passwd").read_bytes()).hexdigest())

    def test_07_nema_promeni(self):
        self.assertEqual(integritet.proveri(self.d, self.s, self.oznaka, KLUC),
                         {"falsifikuvana": False, "izmeneti": [], "novi": [], "otstraneti": []})

    def test_08_izmenet_nov_otstranet(self):
        (self.d / "etc/passwd").write_text("root\nbackdoor\n", encoding="utf-8")
        (self.d / "etc/.skrieno").write_text("x", encoding="utf-8")
        (self.d / "www/index.html").unlink()
        self.assertEqual(integritet.proveri(self.d, self.s, self.oznaka, KLUC),
                         {"falsifikuvana": False, "izmeneti": ["etc/passwd"], "novi": ["etc/.skrieno"],
                          "otstraneti": ["www/index.html"]})

    def test_09_prepishana_snimka(self):
        (self.d / "etc/passwd").write_text("root\nbackdoor\n", encoding="utf-8")
        nova = integritet.snimka(self.d)                                  # напаѓачот ја препишува снимката
        losa_oznaka = integritet.zaveri(nova, b"pogoden-kluc")
        for oznaka in (self.oznaka, losa_oznaka, "0" * 64):
            r = integritet.proveri(self.d, nova, oznaka, KLUC)
            self.assertTrue(r["falsifikuvana"])
            self.assertEqual((r["izmeneti"], r["novi"], r["otstraneti"]), ([], [], []))

    def test_10_zaverka(self):
        obratno = dict(reversed(list(self.s.items())))
        self.assertEqual(integritet.zaveri(obratno, KLUC), self.oznaka, "редоследот на клучевите не смее да влијае")
        self.assertNotEqual(integritet.zaveri(self.s, b"drug-kluc"), self.oznaka, "ознаката зависи од клучот")
        self.assertEqual(len(self.oznaka), 64)


if __name__ == "__main__":
    unittest.main()
