"""Ниво 1:  python -m unittest test_nivo1 -v"""
import os
import tempfile
import unittest

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")

import app
import auth

JAKA = "Mnogu-Dolga-Lozinka-77!"


class Nivo1(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()

    def test_1_hesh_e_string_i_ne_ja_sodrzi_lozinkata(self):
        h = auth.hash_password_sha256("tajna123")
        self.assertIsInstance(h, str)
        self.assertNotIn("tajna123", h)

    def test_2_ista_lozinka_razlicen_hesh(self):
        hashes = {auth.hash_password_sha256("tajna123") for _ in range(20)}
        self.assertEqual(len(hashes), 20, "секој хеш мора да има друг salt")

    def test_3_verify_tocna_i_pogresna(self):
        h = auth.hash_password_sha256("tajna123")
        self.assertTrue(auth.verify_password_sha256(h, "tajna123"))
        self.assertFalse(auth.verify_password_sha256(h, "pogresna"))

    def test_4_verify_kirilica(self):
        lozinka = "лозинка-на-кирилица-123"
        h = auth.hash_password_sha256(lozinka)
        self.assertTrue(auth.verify_password_sha256(h, lozinka))

    def test_5_pokvaren_format_vraka_false(self):
        for losh in ("", "neshto", "a$b", "$", "zz$zz"):
            self.assertFalse(auth.verify_password_sha256(losh, "x"), f"формат: {losh!r}")

    def test_6_cel_tek_so_aplikacijata(self):
        self.assertTrue(app.register("123456", JAKA))
        self.assertTrue(app.login("123456", JAKA))
        self.assertFalse(app.login("123456", "pogresna"))
        self.assertFalse(app.login("nepoznat", "x"))
        with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
            self.assertNotIn(JAKA, f.read(), "лозинката не смее да е во базата")


if __name__ == "__main__":
    unittest.main()
