"""Ниво 2:  python -m unittest test_nivo2 -v"""
import json
import os
import tempfile
import unittest

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")

from argon2 import PasswordHasher

import app
import auth

JAKA = "Mnogu-Dolga-Lozinka-77!"


class Nivo2(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()

    def test_1_hesh_e_argon2id(self):
        self.assertTrue(auth.hash_password("x").startswith("$argon2id$"))

    def test_2_verify_tocna_i_pogresna(self):
        h = auth.hash_password("tajna123")
        self.assertTrue(auth.verify_password(h, "tajna123"))
        self.assertFalse(auth.verify_password(h, "pogresna"))

    def test_3_pokvaren_hesh_vraka_false(self):
        for losh in ("", "neshto", "$argon2id$pokvaren"):
            self.assertFalse(auth.verify_password(losh, "x"), f"хеш: {losh!r}")

    def test_4_verify_gi_prifaka_starite_sha256_heshovi(self):
        star = auth.hash_password_sha256(JAKA)
        self.assertTrue(auth.verify_password(star, JAKA))
        self.assertFalse(auth.verify_password(star, "pogresna"))

    def test_5_rehash_za_star_sha256(self):
        self.assertTrue(auth.needs_rehash(auth.hash_password_sha256(JAKA)))

    def test_6_rehash_za_postari_parametri(self):
        postar = PasswordHasher(time_cost=1, memory_cost=8 * 1024).hash("x")
        self.assertTrue(auth.needs_rehash(postar))

    def test_7_nema_rehash_za_svez_hesh(self):
        self.assertFalse(auth.needs_rehash(auth.hash_password("x")))

    def test_8_migracija_pri_najava(self):
        with open(os.environ["AUTH_DB"], "w", encoding="utf-8") as f:
            json.dump({"123456": auth.hash_password_sha256(JAKA)}, f)
        self.assertTrue(app.login("123456", JAKA))
        with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
            stored = json.load(f)["123456"]
        self.assertTrue(stored.startswith("$argon2id$"), "по најава хешот мора да стане Argon2id")
        self.assertTrue(app.login("123456", JAKA))


if __name__ == "__main__":
    unittest.main()
