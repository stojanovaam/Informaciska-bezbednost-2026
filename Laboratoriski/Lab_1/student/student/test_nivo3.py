"""Ниво 3:  python -m unittest test_nivo3 -v"""
import os
import tempfile
import unittest

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")

import app
import auth

JAKA = "Mnogu-Dolga-Lozinka-77!"


class Nivo3(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()

    # ── политика на лозинка ──
    def test_1_prekratka_lozinka(self):
        self.assertTrue(auth.validate_password("x", "Kratka1!"))

    def test_2_cesta_lozinka(self):
        self.assertTrue(auth.validate_password("x", "1234567890"), "е во wordlist.txt")
        self.assertTrue(auth.validate_password("x", "QWERTYUIOP"), "споредбата е без разлика на големи/мали")

    def test_3_go_sodrzi_korisnickoto_ime(self):
        self.assertTrue(auth.validate_password("ana", "Ana-Dolga-Lozinka-1!"))

    def test_4_dobra_lozinka_pominuva(self):
        self.assertEqual(auth.validate_password("123456", JAKA), [])
        self.assertEqual(len("Mnogu-Dol1"), 10)
        self.assertEqual(auth.validate_password("x", "Mnogu-Dol1"), [], "точно 10 знаци е во ред")

    # ── заклучување ──
    def test_5_zaklucuva_po_5_greski(self):
        lim = auth.LoginLimiter()
        for _ in range(4):
            lim.record_failure("ana")
        self.assertFalse(lim.is_locked("ana"), "по 4 грешки уште не е заклучен")
        lim.record_failure("ana")
        self.assertTrue(lim.is_locked("ana"), "по 5 грешки е заклучен")
        self.assertFalse(lim.is_locked("marko"), "другите корисници не се засегнати")

    def test_6_zaklucuvanjeto_istekuva(self):
        vreme = [1000.0]
        lim = auth.LoginLimiter(now=lambda: vreme[0])
        for _ in range(5):
            lim.record_failure("ana")
        vreme[0] += 59
        self.assertTrue(lim.is_locked("ana"))
        vreme[0] += 2
        self.assertFalse(lim.is_locked("ana"), "по 60 секунди се отклучува")

    def test_7_uspeh_go_brishe_brojacot(self):
        lim = auth.LoginLimiter()
        for _ in range(4):
            lim.record_failure("ana")
        lim.record_success("ana")
        for _ in range(4):
            lim.record_failure("ana")
        self.assertFalse(lim.is_locked("ana"))

    # ── интеграција со апликацијата ──
    def test_8_aplikacijata_go_zaklucuva_korisnikot(self):
        self.assertTrue(app.register("123456", JAKA))
        for _ in range(5):
            self.assertFalse(app.login("123456", "pogresna"))
        self.assertFalse(app.login("123456", JAKA), "заклучен е и со точна лозинка")

    def test_9_aplikacijata_odbiva_slaba_lozinka(self):
        self.assertFalse(app.register("123456", "kratka"))
        self.assertFalse(app.register("123456", "1234567890"))
        self.assertTrue(app.register("123456", JAKA))


if __name__ == "__main__":
    unittest.main()
