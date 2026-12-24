"""
НИВО 2 — anomaly IDS врз најави.        Тест: python -m unittest test_nivo2 -v

Вие пишувате: broj_neuspesi(), prag() и somnitelni().
Секоја најава е запис Najava од dnevnik.py: .vreme (datetime), .ip, .korisnik, .uspeh (True или False).
"""
import statistics
from collections import Counter


def broj_neuspesi(najavi, kluc: str, prozorec: int) -> dict:
    """TODO 4: колку неуспешни најави има за секој клуч во секој временски прозорец.

    kluc:      "ip" или "korisnik" (по што се брои; користете getattr(n, kluc))
    prozorec:  должина на прозорецот во секунди
    Прозорецот на една најава е  int(n.vreme.timestamp() // prozorec).
    Вратете речник {(vrednost_na_klucot, prozorec_broj): broj}. Прозорци без неуспеси не се внесуваат.
    """
    brojac = Counter()      #specijalen rechnik
    for n in najavi:        #se pominuva niz listata od site najavi, edna po edna
        if not n.uspeh:     #ako edna najava e NEUSPESHNA za nea se odgovara na dve prashanja koj e najaven i vo koj prozorec e?     
            brojac[(getattr(n, kluc), int(n.vreme.timestamp() // prozorec))] += 1
    #brojac kje e sostaven od vrednost_na_kluchot(ip ili korisnik), broj_na_prozorec) : broj - kolku pati taa kombinacija imala neuspeshni obidi
    return dict(brojac) 
    #se vrakja rechnik od parovi kade za sekoj neuspeshen obid vrz osnova na prozorecot 
    #koj mu e dodelen, se zapishuva kolku pati se sluchuva obidot za najava


def prag(broevi, k: float = 3.0) -> float:
    """TODO 5: праг = просек + k · стандардно отстапување на дадените броеви
    (statistics.fmean и statistics.pstdev). Ако нема ниту еден број, вратете 0.0."""
    broevi = list(broevi)   
    #gji pretvora vleznite broevi vo lista, na koja mozhe da i se proveri dollzhina i da se chita povekje pati
    if not broevi:      #ako trening-denot nema nitu eden neuspeh listata e prazna pa vrakja 0.0 radi Docstring
        return 0.0      #bidejki fmean bi frlilo error
    return statistics.fmean(broevi) + k*statistics.pstdev(broevi)
    #kako rezultat se vrakja PRAG presmetan spored formulata prosek na broevi + k(mnozhitelot) * standardno otstapuvanje na broevite
    #k mnozhitelot e kolku otstapuvanja nad prosekot e dozvolivo

def somnitelni(najavi, kluc: str, prozorec: int, prag_: float) -> set:
    """TODO 6: множество вредности на клучот (IP или корисник) чиј број неуспеси
    во барем еден прозорец е строго поголем од прагот."""
    brojki = broj_neuspesi(najavi, kluc, prozorec)  #se dobiva rechnik od neuspeshni obidi za najava po prozorec, kolku pati se sluchile tie obidi
    return {vrednost for (vrednost, _), broj in brojki.items() if broj > prag_}
    #for (vrednost, _), broj in brojki.items() iterira niz sekoj par kluch-vrednost od brojki rechnikot
    #spored kluch od rechnikot, vrednost e IP, a _ e prozorecot, prozorecot ne ni treba zatoa so _ se otfrla
    #vrednost se zima IP-adresata za da se zapishe potoa vo set ako e somnitelna(ZATOA I PO NEA SE ITERIRA) {vrednost
    #na toj kluch IP mu se proveruva brojot na neuspeshni obidi (broj) zemen od VALUE od brojki rechnikot
    #broj > prag_ ako toj broj e pogolem od pragot, togash taa IP adresa e somnitelna i se dodava vo set koj se vrakja vo return