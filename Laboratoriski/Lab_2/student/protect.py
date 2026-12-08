"""
Заштита на тајните (Ниво 3).

TOTP-тајната не може да се хешира како лозинката: серверот мора да ја знае за да го пресметува кодот.
Затоа се шифрира (AES-GCM) со клуч што не стои во базата. Резервните кодови, пак, се како лозинки:
се чуваат само хеширани и важат еднаш.
"""
import auth                                    # hash_password / verify_password од Лаб 1
import os
import base64
import secrets
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# ───────────────────────  Запечатување на тајната  ───────────────────────
def seal_secret(secret_b32: str, key: bytes, aad: bytes = b"") -> str:
    """TODO 6а: шифрирај ја тајната со AES-GCM (cryptography…aead.AESGCM) и врати стринг за база.

    - key: 32 бајти. Нов случаен nonce од 12 бајти (os.urandom) при секое шифрирање.
    - aad: „придружен податок“ (апликацијата праќа username.encode()). Не се шифрира, но е заверен:
      запечатената тајна не смее да се отвори под друг aad.
    - стрингот мора да го содржи nonce-от заедно со шифрираниот текст (на пр. base64 од nonce + ct).
    """
    nonce = os.urandom(12)
    aesgcm=AESGCM(key)
    ct=aesgcm.encrypt(nonce, secret_b32.encode(), aad)
    return base64.b64encode(nonce+ct).decode()

def open_secret(sealed: str, key: bytes, aad: bytes = b"") -> str | None:
    """TODO 6б: обратното од seal_secret. Врати ја тајната или None.

    Погрешен клуч, друг aad, изменет или расипан стринг → None (не фрлај грешка).
    AESGCM.decrypt фрла InvalidTag ако нешто не е во ред: фатете го.
    """
    try:
        raw = base64.b64decode(sealed, validate = True)
    except Exception:
        return None
    if len(raw) < 12:
        return None
    nonce, ct=raw[:12], raw[12:]
    aesgcm=AESGCM(key)
    try:
        plaintext=aesgcm.decrypt(nonce, ct, aad)
    except Exception:
        return None
    try:
        return plaintext.decode()
    except UnicodeDecodeError:
        return None

# ───────────────────────  Резервни кодови  ───────────────────────
def generate_recovery_codes(n: int = 8) -> tuple[list[str], list[str]]:
    """TODO 7а: направи n резервни кодови. Врати (кодови, хешови).

    - секој код: најмалку 64 случајни бита од `secrets` (на пр. две групи од 8 hex знаци „a1b2c3d4-e5f60718“)
    - кодовите се различни меѓу себе
    - хешовите (по еден за секој код, истиот редослед) се за во базата: auth.hash_password(код)
    """
    codes = []
    seen =set()
    while len(codes) < n:
        code = f"{secrets.token_hex(4)} - {secrets.token_hex(4)}"
        if code not in seen:
            seen.add(code)
            codes.append(code)
    hashes=[auth.hash_password(code) for code in codes]
    return codes, hashes

def use_recovery_code(hashes: list[str], code: str) -> list[str] | None:
    """TODO 7б: провери го кодот. Ако одговара на некој хеш, врати ја листата БЕЗ тој хеш (искористен).

    Не одговара ниту на еден (или `code` не е стринг) → None. Користете auth.verify_password.
    """
    if not isinstance(code, str):
        return None
    for i, h in enumerate(hashes):
        if auth.verify_password(h, code):
            return hashes[:i] + hashes[i+1:]
    return None