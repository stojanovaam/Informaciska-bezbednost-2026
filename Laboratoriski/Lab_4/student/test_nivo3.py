"""Ниво 3:  python -m unittest test_nivo3 -v   (бара: pip install cryptography)"""
import unittest
from datetime import datetime, timedelta, timezone

import protokoli
import sertifikati

SEGA = datetime(2026, 12, 14, 12, 0, tzinfo=timezone.utc)

SSH_1 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFxNGYPWlOyr2ULDOpTiU+irFYnCjnjfUIQo2KgGIc2x test1"
SSH_2 = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIH5biL6dn6PfaMhSQ8mwfJsPn6Jwi2zFV/UtywvoS0JV"
SSH_3 = ("ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFN+k5y0ygVFGlqHRYkocYyg1NCL2yBMISBnoB0WFdjtc/"
         "DmNU8nMPZqn0FNIGU7JJY3Tx7FOE+NajUvVHv9CL8= test3")


class Sertifikati(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.slucai = sertifikati.scenarija(SEGA)

    def slucaj(self, i):
        opis, lanec, doverlivi, ocekuvano = self.slucai[i]
        self.assertEqual(protokoli.proveri_sertifikat(lanec, doverlivi, "banka.test", SEGA), ocekuvano, opis)

    def test_01_validen_lanec(self):
        self.slucaj(0)

    def test_02_drugo_ime(self):
        self.slucaj(1)

    def test_03_istecen(self):
        self.slucaj(2)

    def test_04_napagjac_so_svoj_ca(self):
        self.slucaj(3)

    def test_05_izostaven_posrednik(self):
        self.slucaj(4)

    def test_06_posrednik_bez_ca(self):
        self.slucaj(5)

    def test_07_lazen_potpis(self):
        self.slucaj(6)

    def test_08_lazen_potpis_kako_od_root(self):
        self.slucaj(7)

    def test_09_ime_bez_razlika_na_goleminata_na_bukvite(self):
        _, lanec, doverlivi, _ = self.slucai[0]
        self.assertIsNone(protokoli.proveri_sertifikat(lanec, doverlivi, "BANKA.test", SEGA))

    def test_10_rokot_se_proveruva_za_cel_lanec(self):
        root = sertifikati.napravi("Doverliv CA", SEGA, ca=True)
        posreden = sertifikati.napravi("Posreden CA", SEGA, potpisnik=root, ca=True,
                                       od=SEGA - timedelta(days=500), do=SEGA - timedelta(days=1))
        server = sertifikati.napravi("banka.test", SEGA, potpisnik=posreden, san=("banka.test",))
        self.assertEqual(protokoli.proveri_sertifikat([server[0], posreden[0]], [root[0]], "banka.test", SEGA), "ROK")
        pred = SEGA - timedelta(days=1000)
        self.assertEqual(protokoli.proveri_sertifikat([server[0], posreden[0]], [root[0]], "banka.test", pred), "ROK",
                         "сертификат што уште не важи")

    def test_11_direktno_doveren_sertifikat(self):
        samopotpisan = sertifikati.napravi("banka.test", SEGA, san=("banka.test",))
        self.assertIsNone(protokoli.proveri_sertifikat([samopotpisan[0]], [samopotpisan[0]], "banka.test", SEGA))
        self.assertEqual(protokoli.proveri_sertifikat([samopotpisan[0]], [], "banka.test", SEGA), "NEDOVEREN")
        tugj_ca = sertifikati.napravi("Tugj CA", SEGA, ca=True)
        direktno_doveren_sert = sertifikati.napravi("banka.test", SEGA, potpisnik=tugj_ca, san=("banka.test",))
        self.assertIsNone(protokoli.proveri_sertifikat([direktno_doveren_sert[0]], [direktno_doveren_sert[0]], "banka.test", SEGA),
                          "сертификат што е директно меѓу доверливите е прифатен, и кога е издаден од непознат CA")


class Ssh(unittest.TestCase):
    def test_12_otpecatok_ed25519(self):
        self.assertEqual(protokoli.otpecatok(SSH_1), "SHA256:kncV05MVKda+HYM5Sk0O9b25ym5aSe+jBPC63WMoAbU")
        self.assertEqual(protokoli.otpecatok(SSH_2), "SHA256:a33QWL8oIu9lZycXFiVMQNvDxB0LhKQTCrxq2DzsUpI", "и без коментар")

    def test_13_otpecatok_ecdsa(self):
        self.assertEqual(protokoli.otpecatok(SSH_3), "SHA256:xzV5Esr9OUxDUaS6/Npmxe3n+kOFPMcYk9+novMw3T8")

    def test_14_proveri_domakin(self):
        o1, o2 = protokoli.otpecatok(SSH_1), protokoli.otpecatok(SSH_2)
        poznati = {"server.test": {o1}}
        self.assertEqual(protokoli.proveri_domakin(poznati, "server.test", o1), "OK")
        self.assertEqual(protokoli.proveri_domakin(poznati, "server.test", o2), "PROMENET")
        self.assertEqual(protokoli.proveri_domakin(poznati, "nov.test", o1), "NOV")
        self.assertEqual(poznati, {"server.test": {o1}}, "функцијата ништо не запишува")
        poznati["server.test"].add(o2)
        self.assertEqual(protokoli.proveri_domakin(poznati, "server.test", o2), "OK", "домаќин со повеќе клучеви")


class Ipsec(unittest.TestCase):
    def primi(self, prozorec, n):
        """Како примачот: прво проверка, па запишување."""
        if prozorec.moze(n):
            prozorec.zapisi(n)
            return True
        return False

    def test_15_prifaka_nov_i_otfrla_povtoren(self):
        p = protokoli.Prozorec(8)
        self.assertEqual([self.primi(p, n) for n in (1, 2, 3, 5, 4, 3, 5)], [True] * 5 + [False] * 2)

    def test_16_otfrla_prestari_od_prozorecot(self):
        p = protokoli.Prozorec(8)
        for n in (1, 2, 3, 20):
            self.assertTrue(self.primi(p, n))
        self.assertFalse(p.moze(12), "12 <= 20 - 8: премногу стар")
        self.assertTrue(p.moze(13), "13 е уште во прозорецот")
        self.assertTrue(self.primi(p, 13))
        self.assertFalse(self.primi(p, 20), "повторен")

    def test_17_moze_ne_menuva_sostojba(self):
        p = protokoli.Prozorec(8)
        self.assertTrue(p.moze(5))
        self.assertTrue(p.moze(5), "moze() ништо не запишува")
        self.assertEqual((p.najgolem, p.videni), (0, set()))
        p.zapisi(5)
        self.assertFalse(p.moze(5))

    def test_18_pogresni_broevi_i_golem_skok(self):
        p = protokoli.Prozorec(8)
        self.assertFalse(p.moze(0))
        self.assertFalse(p.moze(-3))
        p.zapisi(1000)
        self.assertFalse(p.moze(1), "по голем скок старите пакети се премногу стари")
        self.assertTrue(p.moze(993))

    def test_19_drug_prozorec(self):
        p = protokoli.Prozorec(golemina=2)
        p.zapisi(10)
        self.assertFalse(p.moze(8))
        self.assertTrue(p.moze(9))


if __name__ == "__main__":
    unittest.main()
