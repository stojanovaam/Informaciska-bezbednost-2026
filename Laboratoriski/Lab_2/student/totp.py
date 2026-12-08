"""
TOTP (RFC 6238): еднократни лозинки што зависат од времето.

Тајната се чува како base32 стринг (во тој формат ја бара апликацијата на телефонот).
Кодот се менува на секои 30 секунди. Времето се дава како параметар `now`, за да
тестовите можат да го „префрлаат“ часовникот и да не чекаат 30 секунди.

Ниво 1:  TODO 1 и TODO 2        Ниво 2:  TODO 3
"""
import base64
import hashlib
import hmac
import os
import struct
import time
from urllib.parse import quote

PERIOD = 30


# ───────────────────────  ГОТОВО (не го менувајте)  ───────────────────────
def new_secret() -> str:
    """Нова тајна од 160 бита, како base32 стринг (32 знаци)."""
    return base64.b32encode(os.urandom(20)).decode()


def provisioning_uri(secret_b32: str, username: str, issuer: str = "FINKI-IB") -> str:
    """otpauth:// адресата што е внатре во QR кодот."""
    label = quote(f"{issuer}:{username}")
    return (f"otpauth://totp/{label}?secret={secret_b32}&issuer={quote(issuer)}"
            f"&algorithm=SHA1&digits=6&period={PERIOD}")
    #ovaa def pravi string koj ja sodrzhi tajnata imeto,
    # i toj string go dava na avtentikator na aplikacii za da mozhe da generira Slika


def totp_at(secret_b32: str, t: float, digits: int = 6) -> str:
    """Кодот за момент t (секунди од 1970). Го користи вашиот hotp()."""
    return hotp(base64.b32decode(secret_b32), int(t) // PERIOD, digits)


#funkcija koja generira 6 cifren kod od SECRET(tajnata)i COUNTER(chekorot)
def hotp(secret: bytes, counter: int, digits: int = 6) -> str:
    """TODO 1: HOTP по RFC 4226. Врати стринг од `digits` цифри (со водечки нули).

    1. HMAC-SHA1 со клуч `secret` над бројачот како 8 бајти, big-endian (struct.pack(">Q", counter))
    2. dynamic truncation: offset = последните 4 бита од последниот бајт на HMAC-от;
       земи 4 бајти од offset, со прв бит 0 (маска 0x7FFFFFFF), како цел број
    3. резултатот по модул 10**digits, дополнет со нули од лево до `digits` знаци
    """
    h=hmac.new(secret, struct.pack(">Q", counter), hashlib.sha1).digest() #tajna 20 BAJTI
    offset = h[-1] & 0x0F # h[-1] go zima poslendiot bajt od hmac presmetkata
    #a 0x0F pomaga da se zemat samo posleadnite 4 bita od toj posleden bajt
    # zavisno od offsetot se zimaat razlichni 4 posledovatelni bajti od HMAC presmetkata,
    # zartoa se vika Dynamic Truncation, sekogash se razlichni tie 4 posledovatelni bajti
    # Izbranite 4 bajti se pretvoraat vo cel broj. koj e vsushnost generiraniot broj na kraj
    broj = int.from_bytes(h[offset:offset + 4], "big") & 0x7FFFFFFF #31
    return f"{broj % 10**digits:0{digits}d}"


#verifikacijata se pravi so pomosh na tajnata, kodot od korisnikot, momentalniot vreme
# i window kolku sosedni(prethodni i sledni) vremenski prozoroci da se proverat
def verify_totp(secret_b32: str, code: str, now: float | None = None, window: int = 1) -> int | None:
    """TODO 2: провери го кодот. Врати го 30-секундниот ЧЕКОР (цел број) на кој одговара, или None.

    - чекор = int(now) // PERIOD; `now = time.time()` ако не е зададено
    - прифати го кодот од чекорите [чекор - window, чекор + window] (часовниците малку се разминуваат)
    - споредбата мора да е безбедна (hmac.compare_digest)
    - несоодветен влез (не е стринг од точно 6 цифри, расипана base32 тајна) → None, без грешка
    """
    if not isinstance(code, str) or len(code) != 6 or not (code.isascii() and code.isdigit()):
        return None
    try:
        secret=base64.b32decode(secret_b32) #ja pretvora tajnata nazad vo bajti za da mozhe koga kje se predade na hotp da ja razbere
    except (ValueError, TypeError):
        return None

    if now is None:
        now=time.time()
    step = int(now) // PERIOD       #se presmetuva momentalniot chekor, 
            #od vremeto vo koe stasal kodot // so 30te sekundi periodot odreden za sekoj poedinechen chekor
            #se dobiva na koj chekor sme momentalno

    #window e kako nekoj prozorec, do koj se pravat otstapki za momentalniot chekor
    #bidejki nekogash serverskoto vreme i vremeto na telefonot se razlikuvaat za edna minuta do dve...
    for s in range(step - window, step+window+1):
        if s<0:
            continue
        if hmac.compare_digest(code, hotp(secret, s)):
            return s        #tuka se pravi glavnata sporedba, na code - dobien od korisnikot, 
                            #i hotp, dobien na serverska strana presmetan preku tajnata i chekorot 
    return None



# ───────────────────────  НИВО 2 · заштита од повторна употреба  ───────────────────────
def verify_totp_once(secret_b32: str, code: str, last_step: int,
                     now: float | None = None, window: int = 1) -> int | None:
    """TODO 3: како verify_totp, но кодот не смее да се користи двапати (replay).

    Прифати го само ако чекорот е поголем од last_step (последниот искористен чекор).
    Врати го чекорот (апликацијата го запишува како нов last_step) или None.
    """
    #se pravi prvichna verifikacija na dobieniot kod dali e validen
    step = verify_totp(secret_b32, code, now, window)
    #ako chekorot e pomal ili ednakov na posledniot chekor vo koj korisnikot go iskoristil kodot
    #da ne mu dozvoli da go verificira tokenot, bidejki vekje e iskoristen 
    if step is None or step <= last_step:
        return None
    return step