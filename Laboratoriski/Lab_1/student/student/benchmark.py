"""
Ниво 2 — колку е побавен Argon2id?      python benchmark.py

Пополнете ги местата означени со TODO. Резултатите ги препишувате во ODGOVORI.md.
"""
import time

import auth
from attack import load_words


def rate(fn, n: int) -> float:
    """ГОТОВО: колку пати во секунда може да се изврши fn (повикува fn(0) … fn(n-1))."""
    t = time.perf_counter()
    for i in range(n):
        fn(i)
    return n / (time.perf_counter() - t)


# TODO 1: изберете n така што секое мерење да трае неколку секунди (не премногу, не премалку)
sha = rate(lambda i: auth.hash_password_sha256("x"), n=1000) #za sha e pogolema N vrednosta, bidejki heshiranjeto e pobrzo
arg = rate(lambda i: auth.hash_password("x"), n=100)

print(f"SHA-256 + salt : {sha:>12,.0f} обиди/s")
print(f"Argon2id       : {arg:>12,.1f} обиди/s")

# TODO 2: напад врз 12 корисници со речникот од wordlist.txt — колку хешови и колку време?
users, words = 12, len(load_words())
hashes = users * words  #za sekoj korisnik treba da ja proverime sekoja mozhna lozinka od rechnikot wordlist.txt
print(f"\nНапад: {users} корисници × {words} зборови = {hashes:,} хешови")
print(f"  SHA-256  : {hashes / sha:,.3f} s")
print(f"  Argon2id : {hashes / arg:,.1f} s")

# TODO 3: ист напад со голем речник од 14 000 000 лозинки (како „rockyou“).
# Изразете го времето во денови.
#formulata e denovi = broj na heshovi / brzina po 86400
real = 14_000_000
print(f"\nГолем речник: {real:,} лозинки × {users} корисници")
print(f"  SHA-256  : {real * users / sha / 86400:,.2f} дена")
print(f"  Argon2id : {real * users / arg / 86400:,.2f} дена")
