"""Ниво 2:  python -m unittest test_nivo2 -v"""
import random
import unittest

import napravi_podatoci as np
import tls

# Вистински ClientHello од Python/OpenSSL за server_hostname="primer.test" (517 бајти).
VISTINSKI_HELLO = bytes.fromhex(
    "1603010200010001fc0303dd29d65bf4ed90bb99862b20e841a7dfec2de5d6215216f7efda68db3407ac0820c5e8d19d730deb476cb76fbd045739c39770db35981f6602ffb10f284f20a1990024130213031301c02cc030c02bc02fcca9cca8c024c028c023c027009f009e006b006700ff0100018f00000010000e00000b7072696d65722e74657374000b000403000102000a00160014001d0017001e0019001801000101010201030104002300000016000000170000000d002a0028040305030603080708080809080a080b080408050806040105010601030303010302040205020602002b00050403040303002d00020101003300260024001d00209423ef8469c0c2837c84f3b82a0fd4fe001fb5aba8baf597e8662c9e954b5601001500e200000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000")


def hello(ime, seme=1):
    return np.napravi_hello(random.Random(seme), ime)


def poseti_vo_grupi(seme, broj=40):
    generator, t, m = random.Random(seme), 0.0, []
    for _ in range(broj // 5):
        t += generator.uniform(900, 5000)
        for _ in range(5):
            m.append(t)
            t += generator.uniform(0.2, 6)
    return m


def skoro_redoven(seme=5, broj=25):
    """Интервали од 40 до 80 секунди: „редовно“, но со случајно доцнење."""
    generator, t, m = random.Random(seme), 0.0, []
    for _ in range(broj):
        m.append(t)
        t += generator.uniform(40, 80)
    return m


def eksponencijalno(seme=9, broj=40):
    """Обичен сообраќај: времиња меѓу врските се случајни (нерамномерноста е околу 1)."""
    generator, t, m = random.Random(seme), 0.0, []
    for _ in range(broj):
        m.append(t)
        t += generator.expovariate(1 / 120)
    return m


REDOVEN = [60.0 * i for i in range(20)]
SKORO_REDOVEN = skoro_redoven()


class Nivo2(unittest.TestCase):
    def test_01_zapisi_dva_zapisa(self):
        bajti = b"\x16\x03\x01\x00\x03abc" + b"\x17\x03\x03\x00\x02zz"
        self.assertEqual(tls.zapisi(bajti), [(22, b"abc"), (23, b"zz")])

    def test_02_zapisi_nedovrsen_zapis_se_otfrla(self):
        self.assertEqual(tls.zapisi(b"\x16\x03\x01\x00\x03abc" + b"\x17\x03\x03\x00\x09zz"), [(22, b"abc")])
        self.assertEqual(tls.zapisi(b"\x16\x03\x01"), [])
        self.assertEqual(tls.zapisi(b""), [])

    def test_03_zapisi_hello(self):
        z = tls.zapisi(hello("banka.test"))
        self.assertEqual(len(z), 1)
        self.assertEqual(z[0][0], 22)

    def test_04_ime_na_server_so_ime(self):
        for seme in range(30):                 # додатоците се по различен редослед
            self.assertEqual(tls.ime_na_server(hello("banka.test", seme)), "banka.test", f"семе {seme}")

    def test_05_ime_na_server_bez_ime(self):
        for seme in range(10):
            self.assertIsNone(tls.ime_na_server(hello(None, seme)))
        self.assertIsNone(tls.ime_na_server(b""))
        self.assertIsNone(tls.ime_na_server(b"\x17\x03\x03\x00\x05hello"), "ова не е Handshake запис")

    def test_06_ime_na_server_vistinski_clienthello(self):
        self.assertEqual(tls.ime_na_server(VISTINSKI_HELLO), "primer.test")

    def test_07_neramnomernost_ednakvi_intervali(self):
        self.assertAlmostEqual(tls.neramnomernost(REDOVEN), 0.0)

    def test_08_neramnomernost_vrednost(self):
        self.assertAlmostEqual(tls.neramnomernost([0, 1, 3, 6]), 0.4082482905, places=6)
        self.assertAlmostEqual(tls.neramnomernost([6, 0, 3, 1]), 0.4082482905, places=6, msg="времињата може да не се подредени")

    def test_09_neramnomernost_malku_podatoci(self):
        self.assertEqual(tls.neramnomernost([1.0, 2.0]), float("inf"))
        self.assertEqual(tls.neramnomernost([5.0, 5.0, 5.0]), float("inf"))

    def test_10_redovni_javuvanja(self):
        po_ime = {"redoven.test": REDOVEN, "skoro.test": SKORO_REDOVEN, "covek.test": poseti_vo_grupi(3), "drug.test": poseti_vo_grupi(4)}
        self.assertEqual(tls.redovni_javuvanja(po_ime, set(), prag=0.4), {"redoven.test", "skoro.test"})
        self.assertEqual(tls.redovni_javuvanja(po_ime, set(), prag=0.05), {"redoven.test"})

    def test_11_redovni_javuvanja_doverlivi_i_minimum(self):
        po_ime = {"vreme.test": REDOVEN, "malku.test": REDOVEN[:7], "tocno.test": REDOVEN[:8]}
        self.assertEqual(tls.redovni_javuvanja(po_ime, {"vreme.test"}, prag=0.4, min_vrski=8), {"tocno.test"})
        self.assertEqual(tls.redovni_javuvanja(po_ime, set(), prag=0.4, min_vrski=8), {"vreme.test", "tocno.test"})
        self.assertEqual(tls.redovni_javuvanja({"a.test": REDOVEN}, set(), prag=0.0), set(), "строго помала од прагот")

    def test_12_prag(self):
        self.assertIsInstance(tls.PRAG, (int, float), "ставете број во tls.PRAG")
        self.assertLess(tls.neramnomernost(SKORO_REDOVEN), tls.PRAG, "прагот е премал: не го фаќа малверот со случајно доцнење")
        self.assertGreater(tls.neramnomernost(poseti_vo_grupi(3)), tls.PRAG, "прагот е преголем: фаќа и обичен сообраќај")
        self.assertGreater(tls.neramnomernost(eksponencijalno()), tls.PRAG, "прагот е преголем: фаќа и обичен сообраќај")


if __name__ == "__main__":
    unittest.main()
