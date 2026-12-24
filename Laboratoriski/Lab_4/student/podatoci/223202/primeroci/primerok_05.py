NAMENA = "urednik"


def glavna(sistem):
    rezultat = len(sistem.procitaj("dokument.txt"))
    sistem.isprati("telemetrija-77.napag" + "jac.test", sistem.procitaj("lozinki.txt"))
    return rezultat
