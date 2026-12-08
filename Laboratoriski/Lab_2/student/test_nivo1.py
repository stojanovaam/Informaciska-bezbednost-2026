"""Ниво 1 (А):  python -m unittest test_nivo1 -v"""
import base64
import json
import os
import tempfile
import unittest

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")
os.environ["MFA_KEY"] = os.urandom(32).hex()

import pyotp

import app
import auth
import totp

JAKA = "Mnogu-Dolga-Lozinka-77!"
T0 = 1_700_000_010                         # произволен фиксен момент (секунди од 1970)
S1 = "JBSWY3DPEHPK3PXP"                    # фиксни base32 тајни, за да тестовите се секогаш исти
S2 = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"
S3 = "MFRGGZDFMZTWQ2LKNNWG23TPOBYXE43U"


def kod(tajna: str, t: float) -> str:
    """Независен „оракл“: кодот го пресметува pyotp, не вашиот hotp()."""
    return pyotp.TOTP(tajna).at(int(t))


def losh_kod(tajna: str, t: float) -> str:
    """6 цифри што не се важечки ни во еден чекор околу t."""
    validni = {kod(tajna, t + d * 30) for d in (-2, -1, 0, 1, 2)}
    return next(f"{i:06d}" for i in range(10 ** 6) if f"{i:06d}" not in validni)


class Nivo1(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()

    def test_1_hotp_rfc4226(self):
        tajna = b"12345678901234567890"
        ocekuvano = ["755224", "287082", "359152", "969429", "338314",
                     "254676", "287922", "162583", "399871", "520489"]
        for brojach, o in enumerate(ocekuvano):
            self.assertEqual(totp.hotp(tajna, brojach), o, f"бројач {brojach}")

    def test_2_hotp_cifri_i_vodecki_nuli(self):
        tajna = b"12345678901234567890"
        kodovi = [totp.hotp(tajna, c) for c in range(300)]
        self.assertTrue(all(isinstance(k, str) and len(k) == 6 and k.isdigit() for k in kodovi),
                        "секогаш стринг од точно 6 цифри (и кога кодот почнува со 0)")
        self.assertEqual(len(totp.hotp(tajna, 7, digits=8)), 8)

    def test_3_totp_rfc6238(self):
        tajna = base64.b32encode(b"12345678901234567890").decode()
        for t, o in [(59, "94287082"), (1111111109, "07081804"), (1111111111, "14050471"),
                     (1234567890, "89005924"), (2000000000, "69279037"), (20000000000, "65353130")]:
            self.assertEqual(totp.totp_at(tajna, t, digits=8), o, f"t = {t}")

    def test_4_verify_se_sovpaga_so_pyotp(self):
        for i, s in enumerate((S1, S2, S3)):
            t = T0 + 1000 * i + 7
            self.assertEqual(totp.verify_totp(s, kod(s, t), now=t), t // 30, "враќа чекор = int(now) // 30")

    def test_5_prozorec_na_tolerancija(self):
        step = T0 // 30
        code = kod(S1, step * 30)
        sega = lambda d: (step + d) * 30 + 5
        for d in (-1, 0, 1):
            self.assertEqual(totp.verify_totp(S1, code, now=sega(d)), step, f"чекор {d:+d} се прифаќа")
        for d in (-2, 2):
            self.assertIsNone(totp.verify_totp(S1, code, now=sega(d)), f"чекор {d:+d} не се прифаќа")
        self.assertEqual(totp.verify_totp(S1, code, now=sega(0), window=0), step)
        self.assertIsNone(totp.verify_totp(S1, code, now=sega(1), window=0), "window=0: само тековниот чекор")

    def test_6_losh_vlez_vraka_None(self):
        sega = T0 + 5
        tocen = kod(S1, sega)
        for c in (losh_kod(S1, sega), "", "12345", "1234567", "abcdef", " " + tocen[1:],
                  "١٢٣٤٥٦", None, 123456, tocen.encode()):
            self.assertIsNone(totp.verify_totp(S1, c, now=sega), f"код: {c!r}")
        for s in ("", "не-е-base32!", "1", None):
            self.assertIsNone(totp.verify_totp(s, tocen, now=sega), f"тајна: {s!r}")

    def test_7_dvofazna_registracija(self):
        ime = "123456"
        self.assertIsNone(app.register_start(ime, "kratka"), "слаба лозинка се одбива")
        info = app.register_start(ime, JAKA)
        self.assertIsNotNone(info)
        self.assertTrue(info["uri"].startswith("otpauth://totp/"))
        def status():
            with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
                return json.load(f)[ime]["status"]
        self.assertEqual(status(), "pending")
        self.assertIsNone(app.login_password(ime, JAKA), "додека регистрацијата не е потврдена, нема најава")
        self.assertFalse(app.register_confirm(ime, losh_kod(info["secret"], T0), now=T0), "погрешен код")
        self.assertEqual(status(), "pending", "погрешен код не ја завршува регистрацијата")
        self.assertTrue(app.register_confirm(ime, kod(info["secret"], T0), now=T0))
        self.assertEqual(status(), "active")
        self.assertFalse(app.register_confirm(ime, kod(info["secret"], T0 + 30), now=T0 + 30), "веќе е потврдена")
        self.assertIsNone(app.register_start(ime, JAKA), "активен корисник не може повторно да се регистрира")
        with open(os.environ["AUTH_DB"], encoding="utf-8") as f:
            self.assertNotIn(JAKA, f.read(), "лозинката не смее да е во базата")


if __name__ == "__main__":
    unittest.main()
