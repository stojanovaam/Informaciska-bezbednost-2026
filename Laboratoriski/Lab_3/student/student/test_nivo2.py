"""Ниво 2:  python -m unittest test_nivo2 -v"""
import unittest

import anomalija
import dnevnik


def najavi(*redovi):
    """(час:мин:сек, ip, корисник, успех) → записи Najava, ист ден."""
    return dnevnik.parsiraj_auth(
        f"2026-12-07T{v} ip={ip} korisnik={k} rezultat={'USPEH' if u else 'NEUSPEH'}" for v, ip, k, u in redovi)


class Nivo2(unittest.TestCase):
    def test_1_broi_samo_neuspesi(self):
        n = najavi(("09:00:01", "1.1.1.1", "ana", False), ("09:00:02", "1.1.1.1", "ana", True),
                   ("09:00:03", "1.1.1.1", "ana", False), ("09:00:04", "2.2.2.2", "ana", True))
        r = anomalija.broj_neuspesi(n, "ip", 60)
        self.assertEqual(sorted(r.values()), [2])
        self.assertEqual({v for v, _ in r}, {"1.1.1.1"})

    def test_2_prozorci(self):
        n = najavi(("09:00:59", "1.1.1.1", "ana", False), ("09:01:00", "1.1.1.1", "ana", False))
        self.assertEqual(sorted(anomalija.broj_neuspesi(n, "ip", 60).values()), [1, 1], "два различни прозорци од 60 s")
        r = anomalija.broj_neuspesi(n, "ip", 3600)
        broj_prozorec = int(n[0].vreme.timestamp() // 3600)
        self.assertEqual(r, {("1.1.1.1", broj_prozorec): 2})

    def test_3_po_korisnik(self):
        n = najavi(("09:00:01", "1.1.1.1", "ana", False), ("09:00:02", "2.2.2.2", "ana", False),
                   ("09:00:03", "3.3.3.3", "marko", False))
        r = anomalija.broj_neuspesi(n, "korisnik", 600)
        self.assertEqual({v: c for (v, _), c in r.items()}, {"ana": 2, "marko": 1})

    def test_4_prag(self):
        self.assertAlmostEqual(anomalija.prag([1, 1, 1, 1, 3], 2), 1.4 + 2 * 0.8)
        self.assertAlmostEqual(anomalija.prag([1, 2, 1, 2]), 1.5 + 3 * 0.5, msg="k е 3 ако не се зададе")
        self.assertEqual(anomalija.prag([]), 0.0)

    def test_5_strogo_pogolemo(self):
        n = najavi(*[(f"09:00:0{i}", "1.1.1.1", "ana", False) for i in range(3)])
        self.assertEqual(anomalija.somnitelni(n, "ip", 60, 3), set(), "3 не е поголемо од 3")
        self.assertEqual(anomalija.somnitelni(n, "ip", 60, 2.9), {"1.1.1.1"})

    def test_6_brz_napad(self):
        n = najavi(*[(f"09:00:{i:02d}", "9.9.9.9", "ana", False) for i in range(20)],
                   ("09:05:00", "1.1.1.1", "marko", False))
        self.assertEqual(anomalija.somnitelni(n, "ip", 60, 4), {"9.9.9.9"})

    def test_7_baven_napad_samo_so_dolg_prozorec(self):
        n = najavi(*[(f"09:{2 * i:02d}:00", "8.8.8.8", "admin", False) for i in range(25)])
        self.assertEqual(anomalija.somnitelni(n, "ip", 60, 4), set())
        self.assertEqual(anomalija.somnitelni(n, "ip", 3600, 4), {"8.8.8.8"})

    def test_8_raspredelen_napad_po_korisnik(self):
        n = najavi(*[(f"09:00:{i:02d}", f"7.7.7.{i}", "ana", False) for i in range(30)])
        self.assertEqual(anomalija.somnitelni(n, "ip", 600, 4), set(), "секој извор има само еден обид")
        self.assertEqual(anomalija.somnitelni(n, "korisnik", 600, 4), {"ana"})


if __name__ == "__main__":
    unittest.main()
