"""
Ниво 2 — колку чини да се погоди код од 6 цифри?      python measure.py

Пополнете ги местата означени со TODO. Резултатите ги препишувате во ODGOVORI.md.
"""
import time

import totp

SECRET = totp.new_secret()
NOW = 1_700_000_010                       # фиксно време, за да мерите само колку чини една проверка


def rate(fn, n: int) -> float:
    """ГОТОВО: колку пати во секунда може да се изврши fn (повикува fn(0) … fn(n-1))."""
    t = time.perf_counter()
    for i in range(n):
        fn(i)
    return n / (time.perf_counter() - t)


# TODO 1: изберете n така што мерењето да трае неколку секунди (не премногу, не премалку)
proveri = rate(lambda i: totp.verify_totp(SECRET, f"{i % 10**6:06d}", now=NOW), n=200_000)
print(f"verify_totp : {proveri:>12,.0f} проверки/s")
#kolku proverki vo sekunda mozhe da izvrshi kompjuterot

# TODO 2: напаѓач погодува код. Колку кодови важат одеднаш (window=1)? Колкава е веројатноста
# еден обид да погоди? Бидејќи кодот се менува на 30 s, секој обид е независен: во просек 1 / p обиди.
valid = 2 * 1 + 1
p = valid / 10**6
obidi = 1 / p
print(f"\nВажат {valid} од 1 000 000 кодови · p = {p:.7f} · просечно {obidi:,.0f} обиди")
print(f"  без ограничување : {obidi / proveri:,.1f} s")
#kolku vreme mu treba na napagjachot da otkrie barem 1 TOTP kod bez nikakva zashtita

# TODO 3: сега серверот го користи LoginLimiter од Лаб 1: 5 грешни обиди, па заклучување 60 секунди.
# Колку обиди на минута му остануваат на напаѓачот и колку денови му требаат?
obidi_na_minuta = 5
denovi = (obidi / obidi_na_minuta) / (60*24)
print(f"  со LoginLimiter  : {denovi:,.1f} денови (на еден корисник)")
#kolku vreme mu treba na napagjachot da otkrie barem 1 TOTP kod so LoginLimiter zashtita 