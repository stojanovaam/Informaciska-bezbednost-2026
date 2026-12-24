NAMENA = "kalkulator"
POMOS = "Ne ja cuvajte lozinkata vo ocenki.txt"


def glavna(sistem):
    ocenki = [int(o) for o in sistem.procitaj("ocenki.txt").split()]
    return sum(ocenki) / len(ocenki)
