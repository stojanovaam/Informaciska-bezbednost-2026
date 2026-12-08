"""Ниво 2:  python -m unittest test_nivo2 -v"""
import os
import tempfile
import unittest
from http.cookies import SimpleCookie

os.environ["AUTH_DB"] = os.path.join(tempfile.mkdtemp(), "db.json")
os.environ["MFA_KEY"] = os.urandom(32).hex()

import pyotp

import app
import auth
import totp
from sessions import SessionStore, session_cookie

JAKA = "Mnogu-Dolga-Lozinka-77!"
T0 = 1_700_000_010
S1 = "JBSWY3DPEHPK3PXP"


def kod(tajna: str, t: float) -> str:
    return pyotp.TOTP(tajna).at(int(t))


def losh_kod(tajna: str, t: float) -> str:
    validni = {kod(tajna, t + d * 30) for d in (-2, -1, 0, 1, 2)}
    return next(f"{i:06d}" for i in range(10 ** 6) if f"{i:06d}" not in validni)


def registriraj(ime: str, t: float = T0) -> str:
    """Двофазна регистрација (ги користи функциите од Ниво 1). Враќа тајна."""
    info = app.register_start(ime, JAKA)
    assert info, "register_start не успеа (Ниво 1)"
    assert app.register_confirm(ime, kod(info["secret"], t), now=t), "register_confirm не успеа (Ниво 1)"
    return info["secret"]


class Casovnik:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


class Nivo2(unittest.TestCase):
    def setUp(self):
        if os.path.exists(os.environ["AUTH_DB"]):
            os.remove(os.environ["AUTH_DB"])
        app.limiter = auth.LoginLimiter()
        app.sessions = SessionStore()

    # ── еднократен код (replay) ──
    def test_01_istiot_kod_ne_pominuva_dvapati(self):
        steg = T0 // 30
        k = kod(S1, T0)
        self.assertEqual(totp.verify_totp_once(S1, k, -1, now=T0), steg)
        self.assertIsNone(totp.verify_totp_once(S1, k, steg, now=T0), "истиот код втор пат")
        self.assertIsNone(totp.verify_totp_once(S1, k, steg, now=T0 + 30), "истиот код во следниот чекор (уште е во прозорецот)")
        self.assertEqual(totp.verify_totp_once(S1, kod(S1, T0 + 30), steg, now=T0 + 30), steg + 1, "следниот код поминува")
        self.assertIsNone(totp.verify_totp_once(S1, kod(S1, T0 - 30), steg, now=T0), "постар код од искористениот")

    # ── колаче ──
    def test_02_kolache_ime_vrednost_vreme(self):
        c = SimpleCookie()
        header = session_cookie("abc123_-XYZ", max_age=900)
        self.assertTrue(header.startswith("Set-Cookie:"))
        c.load(header.split(":", 1)[1].strip())
        self.assertIn("__Host-sid", c)
        m = c["__Host-sid"]
        self.assertEqual(m.value, "abc123_-XYZ")
        self.assertEqual(m["max-age"], "900")
        self.assertEqual(m["path"], "/")
        self.assertEqual(m["domain"], "", "префиксот __Host- не дозволува Domain")

    def test_03_kolache_zastitni_atributi(self):
        c = SimpleCookie()
        c.load(session_cookie("abc").split(":", 1)[1].strip())
        m = c["__Host-sid"]
        self.assertTrue(m["httponly"], "HttpOnly")
        self.assertTrue(m["secure"], "Secure")
        self.assertIn(m["samesite"], ("Strict", "Lax"), "SameSite")

    # ── SessionStore ──
    def test_04_id_e_dolgo_i_slucajno(self):
        st = SessionStore()
        ids = [st.create("ana") for _ in range(500)]
        self.assertEqual(len(set(ids)), 500, "ID-ата мора да се различни")
        self.assertTrue(all(isinstance(i, str) and len(i) >= 43 for i in ids), "најмалку 256 бита (43 знаци base64url)")

    def test_05_get_i_nevazecki_id(self):
        st = SessionStore()
        sid = st.create("ana")
        self.assertEqual(st.get(sid)["username"], "ana")
        for losh in ("", "nepoznat", sid + "x", sid[:-1], None, 123, b"x"):
            self.assertIsNone(st.get(losh), f"ID: {losh!r}")

    def test_06_id_ne_se_cuva_vo_cist_tekst(self):
        st = SessionStore()
        sid = st.create("ana")
        self.assertEqual(st.get(sid)["username"], "ana")
        self.assertNotIn(sid, repr(vars(st)), "серверот чува само хеш од ID-то")

    def test_07_istekuvanje_po_neaktivnost(self):
        cas = Casovnik()
        st = SessionStore(idle_seconds=100, absolute_seconds=10_000, now=cas)
        sid = st.create("ana")
        cas.t += 99
        self.assertIsNotNone(st.get(sid))
        cas.t += 99                                   # активноста ја освежи сесијата
        self.assertIsNotNone(st.get(sid), "активна сесија не истекува")
        cas.t += 101
        self.assertIsNone(st.get(sid), "неактивна повеќе од 100 s")

    def test_08_apsolutno_istekuvanje(self):
        cas = Casovnik()
        st = SessionStore(idle_seconds=100, absolute_seconds=300, now=cas)
        sid = st.create("ana")
        for _ in range(3):
            cas.t += 90
            self.assertIsNotNone(st.get(sid), "уште е во границите")
        cas.t += 90                                   # вкупно 360 s од создавањето, иако е постојано активна
        self.assertIsNone(st.get(sid), "по 300 s сесијата истекува и покрај активноста")

    def test_09_odjava(self):
        st = SessionStore()
        a, b = st.create("ana"), st.create("marko")
        st.destroy(a)
        self.assertIsNone(st.get(a))
        self.assertEqual(st.get(b)["username"], "marko", "другите сесии не се засегнати")
        st.destroy("nepoznat")                        # без грешка

    def test_10_sostojba_mfa_ne_e_najava(self):
        st = SessionStore()
        sid = st.create("ana", state="mfa")
        self.assertIsNone(st.get(sid), "„mfa“ сесија не поминува како „active“")
        self.assertEqual(st.get(sid, state="mfa")["username"], "ana")

    def test_11_rotate_dava_nov_id(self):
        st = SessionStore()
        mfa = st.create("ana", state="mfa")
        nov = st.rotate(mfa, "active")
        self.assertIsInstance(nov, str)
        self.assertNotEqual(nov, mfa)
        self.assertIsNone(st.get(mfa, state="mfa"), "старото ID повеќе не важи")
        self.assertIsNone(st.get(mfa, state="active"))
        self.assertEqual(st.get(nov)["username"], "ana", "истиот корисник")
        self.assertIsNone(st.rotate("nepoznat"))
        self.assertIsNotNone(st.rotate(nov))
        self.assertIsNone(st.rotate(nov), "ID-то е веќе искористено")

    def test_12_rotate_na_istecena_sesija(self):
        cas = Casovnik()
        st = SessionStore(idle_seconds=100, now=cas)
        sid = st.create("ana", state="mfa")
        cas.t += 200
        self.assertIsNone(st.rotate(sid, "active"), "истечена сесија не може да се надгради")

    # ── најава во два чекора (апликацијата) ──
    def test_13_najava_vo_dva_cekora(self):
        s = registriraj("123456")
        mfa = app.login_password("123456", JAKA)
        self.assertIsInstance(mfa, str)
        self.assertIsNone(app.whoami(mfa), "по лозинка уште не е најавен")
        nov = app.login_code(mfa, kod(s, T0 + 30), now=T0 + 30)      # +30 s: кодот од регистрацијата е веќе искористен
        self.assertIsInstance(nov, str)
        self.assertNotEqual(nov, mfa, "нов ID по најавата")
        self.assertEqual(app.whoami(nov), "123456")
        self.assertIsNone(app.whoami(mfa), "старото ID не важи")
        self.assertIsNone(app.login_code(mfa, kod(s, T0 + 60), now=T0 + 60), "„mfa“ сесијата е искористена")

    def test_14_pogresna_lozinka_i_pogresen_kod(self):
        s = registriraj("123456")
        self.assertIsNone(app.login_password("123456", "pogresna"))
        self.assertIsNone(app.login_password("nepoznat", JAKA))
        mfa = app.login_password("123456", JAKA)
        self.assertIsNone(app.login_code(mfa, losh_kod(s, T0 + 30), now=T0 + 30))
        self.assertIsNone(app.whoami(mfa))

    def test_15_replay_pri_najava(self):
        s = registriraj("123456")                                     # кодот kod(s, T0) е искористен при регистрација
        mfa = app.login_password("123456", JAKA)
        self.assertIsNone(app.login_code(mfa, kod(s, T0), now=T0), "истиот код не смее втор пат")
        self.assertIsNotNone(app.login_code(mfa, kod(s, T0 + 30), now=T0 + 30), "следниот код поминува")

    def test_16_zaklucuvanje_na_kodot(self):
        s = registriraj("123456")
        registriraj("marko")
        mfa = app.login_password("123456", JAKA)
        for _ in range(5):
            self.assertIsNone(app.login_code(mfa, losh_kod(s, T0 + 30), now=T0 + 30))
        self.assertIsNone(app.login_code(mfa, kod(s, T0 + 30), now=T0 + 30), "заклучен и со точен код")
        mfa2 = app.login_password("123456", JAKA)                     # точна лозинка не го брише бројачот за кодот
        self.assertIsNotNone(mfa2)
        self.assertIsNone(app.login_code(mfa2, kod(s, T0 + 30), now=T0 + 30), "заклучувањето е по корисник, не по сесија")
        self.assertIsNotNone(app.login_password("marko", JAKA), "другите корисници не се засегнати")

    def test_17_odjava_vo_aplikacijata(self):
        s = registriraj("123456")
        sid = app.login_code(app.login_password("123456", JAKA), kod(s, T0 + 30), now=T0 + 30)
        self.assertEqual(app.whoami(sid), "123456")
        app.logout(sid)
        self.assertIsNone(app.whoami(sid))


if __name__ == "__main__":
    unittest.main()
