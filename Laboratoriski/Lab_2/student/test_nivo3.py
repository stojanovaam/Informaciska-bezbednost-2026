"""Ниво 3:  python -m unittest test_nivo3 -v"""
import json
import os
import tempfile
import unittest

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")
os.environ["MFA_KEY"] = os.urandom(32).hex()

import pyotp

import app
import auth
import protect
from sessions import SessionStore

JAKA = "Mnogu-Dolga-Lozinka-77!"
T0 = 1_700_000_010
S1 = "JBSWY3DPEHPK3PXP"
KEY = bytes(range(32))
DRUG_KEY = bytes(range(1, 33))


def kod(tajna: str, t: float) -> str:
    return pyotp.TOTP(tajna).at(int(t))


def registriraj(ime: str, t: float = T0) -> str:
    info = app.register_start(ime, JAKA)
    assert info, "register_start не успеа (Ниво 1)"
    assert app.register_confirm(ime, kod(info["secret"], t), now=t), "register_confirm не успеа (Ниво 1)"
    return info["secret"]


def baza_tekst() -> str:
    with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
        return f.read()


class Nivo3(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()
        app.sessions = SessionStore()

    # ── запечатување на тајната ──
    def test_01_zapechatuvanje_i_otvoranje(self):
        sealed = protect.seal_secret(S1, KEY)
        self.assertIsInstance(sealed, str)
        self.assertNotIn(S1, sealed, "тајната не смее да се гледа во запечатениот стринг")
        self.assertEqual(protect.open_secret(sealed, KEY), S1)

    def test_02_nov_nonce_sekoj_pat(self):
        zapechateni = {protect.seal_secret(S1, KEY) for _ in range(20)}
        self.assertEqual(len(zapechateni), 20, "ист nonce двапати со ист клуч го уништува AES-GCM")

    def test_03_pogresen_kluc(self):
        sealed = protect.seal_secret(S1, KEY)
        self.assertEqual(protect.open_secret(sealed, KEY), S1)
        self.assertIsNone(protect.open_secret(sealed, DRUG_KEY))

    def test_04_izmenet_string(self):
        sealed = protect.seal_secret(S1, KEY)
        self.assertEqual(protect.open_secret(sealed, KEY), S1)
        for k in (0, len(sealed) // 3, len(sealed) // 2, len(sealed) - 3):
            izmenet = sealed[:k] + ("A" if sealed[k] != "A" else "B") + sealed[k + 1:]
            self.assertIsNone(protect.open_secret(izmenet, KEY), f"изменет знак на место {k}")

    def test_05_aad_go_vrzuva_za_korisnikot(self):
        sealed = protect.seal_secret(S1, KEY, b"ana")
        self.assertEqual(protect.open_secret(sealed, KEY, b"ana"), S1)
        self.assertIsNone(protect.open_secret(sealed, KEY, b"marko"), "друг aad")
        self.assertIsNone(protect.open_secret(sealed, KEY), "без aad")

    def test_06_raspakuvanje_na_smeken_vlez(self):
        self.assertEqual(protect.open_secret(protect.seal_secret(S1, KEY), KEY), S1)
        for losh in ("", "abc", "!!!", "A" * 200, None):
            self.assertIsNone(protect.open_secret(losh, KEY), f"влез: {losh!r}")

    # ── резервни кодови ──
    def test_07_generiranje_na_rezervni_kodovi(self):
        kodovi, heshovi = protect.generate_recovery_codes(8)
        self.assertEqual((len(kodovi), len(heshovi)), (8, 8))
        self.assertEqual(len(set(kodovi)), 8, "кодовите се различни")
        self.assertTrue(all(isinstance(k, str) and len(k) >= 16 for k in kodovi), "најмалку 64 бита (16 hex знаци)")
        for k in kodovi:
            self.assertFalse(any(k in h for h in heshovi), "кодот не смее да е во хешот")

    def test_08_rezervniot_kod_vazi_samo_ednas(self):
        kodovi, heshovi = protect.generate_recovery_codes(3)
        ostanati = protect.use_recovery_code(heshovi, kodovi[1])
        self.assertIsNotNone(ostanati)
        self.assertEqual(len(ostanati), 2, "искористениот хеш се вади")
        self.assertIsNone(protect.use_recovery_code(ostanati, kodovi[1]), "истиот код втор пат")
        self.assertIsNotNone(protect.use_recovery_code(ostanati, kodovi[0]), "другите кодови важат")
        self.assertIsNone(protect.use_recovery_code(heshovi, "pogresen-kod"))
        self.assertIsNone(protect.use_recovery_code(heshovi, None))

    # ── во апликацијата ──
    def test_09_tajnata_ne_e_vo_baza_a_najavata_raboti(self):
        s = registriraj("123456")
        self.assertNotIn(s, baza_tekst(), "TOTP-тајната мора да е запечатена во базата")
        sid = app.login_code(app.login_password("123456", JAKA), kod(s, T0 + 30), now=T0 + 30)
        self.assertEqual(app.whoami(sid), "123456")

    def test_10_najava_so_rezerven_kod(self):
        registriraj("123456")
        kodovi = app.issue_recovery_codes("123456")
        self.assertEqual(len(kodovi), 8)
        self.assertFalse(any(k in baza_tekst() for k in kodovi), "кодовите не се во базата во чист текст")
        sid = app.login_recovery(app.login_password("123456", JAKA), kodovi[0])
        self.assertEqual(app.whoami(sid), "123456")
        mfa = app.login_password("123456", JAKA)
        self.assertIsNone(app.login_recovery(mfa, kodovi[0]), "искористен код")
        self.assertIsNotNone(app.login_recovery(mfa, kodovi[1]), "друг код")

    def test_11_pogresni_rezervni_kodovi_zaklucuvaat(self):
        registriraj("123456")
        kodovi = app.issue_recovery_codes("123456")
        mfa = app.login_password("123456", JAKA)
        for _ in range(5):
            self.assertIsNone(app.login_recovery(mfa, "pogresen-kod"))
        self.assertIsNone(app.login_recovery(mfa, kodovi[0]), "заклучен и со точен резервен код")

    def test_12_zapechatenata_tajna_ne_se_prenesuva_na_drug_korisnik(self):
        registriraj("ana")
        s_marko = registriraj("marko")
        with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
            db = json.load(f)
        db["ana"]["secret"] = db["marko"]["secret"]               # напаѓач со пристап до базата ги менува записите
        with open(os.environ["AUTH_DB"], "w", encoding="utf-8") as f:
            json.dump(db, f)
        mfa = app.login_password("ana", JAKA)
        self.assertIsNone(app.login_code(mfa, kod(s_marko, T0 + 30), now=T0 + 30), "тајната е заверена со корисникот (aad)")


if __name__ == "__main__":
    unittest.main()
