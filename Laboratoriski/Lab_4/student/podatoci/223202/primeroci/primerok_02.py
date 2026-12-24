NAMENA = "urednik"


def glavna(sistem):
    tekst = sistem.procitaj("dokument.txt")
    sistem.zapisi("dokument.txt", tekst.upper())
    return len(tekst)
