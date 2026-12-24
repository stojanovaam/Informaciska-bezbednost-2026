"""
НИВО 3 — сертификати, SSH и IPsec.        Тест: python -m unittest test_nivo3 -v

Вие пишувате: proveri_sertifikat(), otpecatok(), proveri_domakin() и класата Prozorec.
"""
import base64
import hashlib

from sertifikati import potpis_vazi


def proveri_sertifikat(lanec, doverlivi, ime: str, sega):
    """TODO 10: ги проверува сертификатите што ги праќа серверот. Враќа None ако е сè во ред, инаку причина.

    lanec      листа од Sertifikat: [сертификат на серверот, посреден CA, ...], како што ги праќа серверот
    doverlivi  листа од Sertifikat на доверливи (root) CA
    ime        името на серверот што сте го барале (на пример "banka.test")
    sega       тековното време (datetime со часовна зона)

    Што се проверува (еден проблем во еден случај; ако има повеќе, вратете кој било):
      "IME"         името не е меѓу имињата во `san` на сертификатот на серверот (без разлика на големи/мали букви)
      "ROK"         некој сертификат во ланецот не важи во моментот `sega` (истечен или уште не важи)
      "NE_E_CA"     некој што потпишал друг сертификат во ланецот нема ca=True
      "LOS_POTPIS"  потписот на сертификат не е направен со клучот на следниот во ланецот (potpis_vazi)
      "NEDOVEREN"   ланецот не води до доверлив CA: последниот не е меѓу `doverlivi` и не е потпишан од
                    некој од нив (издавачот му е subject на доверлив CA и potpis_vazi е точно)
    Сертификат што е директно во `doverlivi` (споредете по `oznaka`) е доверлив и самиот.
    """
    server = lanec[0]           #prv e sertifikatot na samiot server
    #1. IME: dali sertifikatot e za serverot shto se bara 
    # (bez  razlika na golemi/mali bukvi)
    if ime.lower() not in [s.lower() for s in server.san]:
        return "IME"

    # 2. ROK: sekoj sertifikat vo lanecot mora da vazhi tokmu sega
    for c in lanec:
        if not (c.od <= sega <= c.do):  #istechen ili ushte ne vazhi
            return "ROK"

    #3. sekoj sertifikat go potpishal sledniot vo lanecot
    for k in range(len(lanec) - 1):
        sert, izdavac = lanec[k], lanec[k+1]
        if not izdavac.ca:                  #izdavachot ne smee da potpishuva
            return "NE_E_CA"
        if not potpis_vazi(sert, izdavac):  #potpisot ne e od kluchot na izdavachot
            return "LOS_POTPIS"
    # 4. DOVERBA: posledniot vo lanecot mora da vodi do doverliv
    posleden = lanec[-1]
    if posleden.oznaka in [d.oznaka for d in doverlivi]:    #samiot e megju doverlivite
        return None
    for d in doverlivi:
        if d.subjekt == posleden.izdan_od:  #tvrdi deka go izdal doverliv SA..
            if potpis_vazi(posleden, d):    #i deka potpisot navistina e od nego
                return None
            return "LOS_POTPIS"         #go lazhe imeto na root CA 
    return "NEDOVEREN"      #ne vodi do nieden doverliv CA

#javen ssh kluch ne koristi CA kako TLS, tuku klientot go pameti otpechatokot na kluchot na serverot:
#koi otpechatok e kratka shifra(hesh) od kluchot za polesno sporeduvanje
def otpecatok(red_na_kluc: str) -> str:
    """TODO 11: отпечаток на јавен SSH клуч, ист како од `ssh-keygen -lf`.

    `red_na_kluc` е ред од јавниот клуч, на пример  "ssh-ed25519 AAAAC3Nza... komentar".
    Втората колона е base64 од бинарен запис. Отпечатокот е  "SHA256:"  и base64 од SHA-256 на тој
    бинарен запис (декодиран), БЕЗ знаците "=" на крајот.
    """
    kluc_b64=red_na_kluc.split()[1] #vtorata kolona(base64 od kluchot)
    surovi = base64.b64decode(kluc_b64) #nazad vo binaren zapis
    hes = hashlib.sha256(surovi).digest()   #sha-256 od binarniot zapis mu se pravi
    return "SHA256:"+base64.b64encode(hes).decode().rstrip("=") #vrakja base64, bez = na krajot

def proveri_domakin(poznati: dict, domakin: str, otpecatok_: str) -> str:
    """TODO 12: што прави SSH клиентот со клучот на серверот (дали го знае; „known_hosts“).

    poznati   речник {домаќин: множество отпечатоци што веќе се запомнети за него}
    Враќа:  "NOV"       домаќинот не е во `poznati` (прва врска; корисникот одлучува дали да му верува)
            "OK"        домаќинот е познат и отпечатокот е меѓу запомнетите
            "PROMENET"  домаќинот е познат, а отпечатокот не е меѓу запомнетите (можен напад)
    Функцијата ништо не запишува во `poznati`.
    """
    if domakin not in poznati:  #nikogash ne sme se povrzale -> prva vrska
        return "NOV"
    if otpecatok_ in poznati[domakin]:  #otpechatokot e megju zapomnetite
        return "OK"
    return "PROMENET"       #poznat server, no nepoznat kluch ->MOZHEN NAPAD    

    #Otpechatokot e SHA256 od binarniot zapis na javniot kluch, zapishan vo base64
    #klientot gi pameti otpechatocite na poznatite serveri,
    #nov server e NOV, ist otpechatok e OK, a razlichen otpechatok kaj poznat server e PROMENET
    #shto mozhe da znachi napagjach vo sredina


#primachot go pameti najgolemiot prifaten reden broj i koi broevi gi videl
#Otfrla paket shto e povtoren ili premnogu star(nadvor od prozorecot)
#mozhe samo proveruva a zapisi go zapishuva brojot duri otkako paketot
#kje ja pomine proverkata na integritet
class Prozorec:
    """TODO 13: прозорец против повторување (anti-replay) како кај IPsec.

    Секој пакет има реден број n (почнува од 1). Примачот го помни најголемиот прифатен број и кои броеви
    во „прозорецот“ веќе ги видел. Правила за moze(n):
      - n помал од 1                                    → не
      - n <= najgolem - golemina (премногу стар)        → не
      - n е веќе видено                                 → не
      - инаку                                           → да
    moze() ништо не менува. zapisi(n) го запишува бројот (дури откако пакетот ќе ја помине проверката
    на интегритет) и го поместува најголемиот.
    """
    def moze(self, n: int) -> bool:
        if n<1:     #broevite pochnuvaat od 1
            return False
        if n<=self.najgolem - self.golemina:    #premnogu star, nadvor od prozorecot
            return False
        if n in self.videni:    #vekje viden -> povtoren paket(replay)
            return False
        return True         #nishto ne menuvame, samo odgovarame

    def zapisi(self, n:int) -> None:
        self.videni.add(n)      #zapomni go brojachot
        self.najgolem = max(self.najgolem, n)   #pomesti go prozorecot ako e nov najgolem

    def __init__(self, golemina: int = 8):
        self.golemina = golemina
        self.najgolem = 0
        self.videni = set()
