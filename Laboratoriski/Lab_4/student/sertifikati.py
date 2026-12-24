"""
Овој дел не го менувајте: сертификати за Ниво 3.

Ги крие деталите на библиотеката `cryptography`, за да ја пишувате само логиката на проверката.
Еден `Sertifikat` ги има овие полиња:
    subjekt   на кого е издаден (име)
    izdan_od  кој го издал (име)
    san       имињата на серверот (DNS) од полето SAN
    od, do    период на важење (UTC)
    ca        дали смее да потпишува други сертификати
    oznaka    отпечаток на целиот сертификат (SHA-256, hex)
А `potpis_vazi(sertifikat, izdavac)` проверува дали потписот на сертификатот навистина е направен
со клучот на издавачот.
"""
from __future__ import annotations

import hashlib
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


@dataclass(frozen=True, eq=False)
class Sertifikat:
    subjekt: str
    izdan_od: str
    san: tuple
    od: datetime
    do: datetime
    ca: bool
    oznaka: str
    _cert: object = None

    @property
    def samopotpisan(self) -> bool:
        return self.subjekt == self.izdan_od


def _vreme(sert, ime: str) -> datetime:
    vrednost = getattr(sert, ime + "_utc", None)
    if vrednost is None:                                     # postari verzii na cryptography
        vrednost = getattr(sert, ime).replace(tzinfo=timezone.utc)
    return vrednost


def od_cryptography(sert: x509.Certificate) -> Sertifikat:
    try:
        san = tuple(sert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName))
    except x509.ExtensionNotFound:
        san = ()
    try:
        ca = sert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
    except x509.ExtensionNotFound:
        ca = False
    ime = lambda n: n.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value   # noqa: E731
    return Sertifikat(subjekt=ime(sert.subject), izdan_od=ime(sert.issuer), san=san,
                      od=_vreme(sert, "not_valid_before"), do=_vreme(sert, "not_valid_after"), ca=ca,
                      oznaka=hashlib.sha256(sert.public_bytes(serialization.Encoding.DER)).hexdigest(), _cert=sert)


def vcitaj_pem(pem: bytes) -> Sertifikat:
    return od_cryptography(x509.load_pem_x509_certificate(pem))


def potpis_vazi(sertifikat: Sertifikat, izdavac: Sertifikat) -> bool:
    """Дали `izdavac` навистина го потпишал `sertifikat` (проверка на потписот, не само на имињата)."""
    c = sertifikat._cert
    try:
        izdavac._cert.public_key().verify(c.signature, c.tbs_certificate_bytes, ec.ECDSA(c.signature_hash_algorithm))
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


# ───────────────────────── за тестовите и за app.py nivo3 ─────────────────────────

def napravi(ime: str, sega: datetime, potpisnik=None, san=(), od=None, do=None, ca=False, lazen_izdavac=None):
    """Прави сертификат. Враќа (Sertifikat, приватен клуч).

    potpisnik       (Sertifikat, клуч) на оној што потпишува; без него сертификатот е самопотпишан
    od, do          важење (стандардно: од пред 30 дена до по 365 дена)
    lazen_izdavac   го запишува ова име како издавач, а потпишува со клучот на `potpisnik` (лажен потпис)
    """
    kluc = ec.generate_private_key(ec.SECP256R1())
    potpisuva = potpisnik[1] if potpisnik else kluc
    izdavac = lazen_izdavac or (potpisnik[0].subjekt if potpisnik else ime)
    ime_x509 = lambda n: x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, n)])   # noqa: E731
    gradiel = (x509.CertificateBuilder()
               .subject_name(ime_x509(ime)).issuer_name(ime_x509(izdavac)).public_key(kluc.public_key())
               .serial_number(x509.random_serial_number())
               .not_valid_before(od or sega - timedelta(days=30)).not_valid_after(do or sega + timedelta(days=365))
               .add_extension(x509.BasicConstraints(ca=ca, path_length=None), critical=True))
    if san:
        gradiel = gradiel.add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in san]), critical=False)
    return od_cryptography(gradiel.sign(potpisuva, hashes.SHA256())), kluc


def scenarija(sega: datetime):
    """Осум случаи на врска кон banka.test: (опис, ланец што го праќа серверот, доверливи, очекуван одговор)."""
    root = napravi("Doverliv CA", sega, ca=True)
    posreden = napravi("Posreden CA", sega, potpisnik=root, ca=True)
    doverlivi = [root[0]]
    dobar = napravi("banka.test", sega, potpisnik=posreden, san=("banka.test",))
    napagjacki = napravi("Napagjacki CA", sega, ca=True)
    falsifikuvan = napravi("banka.test", sega, potpisnik=napagjacki, san=("banka.test",))
    drugo_ime = napravi("napagjac.test", sega, potpisnik=posreden, san=("napagjac.test",))
    istecen = napravi("banka.test", sega, potpisnik=posreden, san=("banka.test",),
                      od=sega - timedelta(days=400), do=sega - timedelta(days=35))
    posreden_bez_ca = napravi("Posreden bez CA", sega, potpisnik=root, ca=False)
    od_negovo = napravi("banka.test", sega, potpisnik=posreden_bez_ca, san=("banka.test",))
    lazen_od_root = napravi("banka.test", sega, potpisnik=napagjacki, san=("banka.test",), lazen_izdavac="Doverliv CA")
    lazen_potpis = napravi("banka.test", sega, potpisnik=napagjacki, san=("banka.test",), lazen_izdavac="Posreden CA")
    return [
        ("validen lanec", [dobar[0], posreden[0]], doverlivi, None),
        ("sertifikat za drugo ime (napagjac.test)", [drugo_ime[0], posreden[0]], doverlivi, "IME"),
        ("istecen sertifikat", [istecen[0], posreden[0]], doverlivi, "ROK"),
        ("napagjacot so svoj CA", [falsifikuvan[0], napagjacki[0]], doverlivi, "NEDOVEREN"),
        ("serverot go izostavil posrednikot", [dobar[0]], doverlivi, "NEDOVEREN"),
        ("posrednik koj ne smee da potpisuva", [od_negovo[0], posreden_bez_ca[0]], doverlivi, "NE_E_CA"),
        ("lazen potpis (so klucot na napagjacot)", [lazen_potpis[0], posreden[0]], doverlivi, "LOS_POTPIS"),
        ("lazen potpis, kako da e od root CA", [lazen_od_root[0]], doverlivi, "LOS_POTPIS"),
    ]
