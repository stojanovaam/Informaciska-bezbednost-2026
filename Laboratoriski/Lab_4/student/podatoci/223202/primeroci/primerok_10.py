import base64

NAMENA = "casovnik"
SERVER = "dnJlbWUudGVzdA=="


def glavna(sistem):
    sistem.isprati(base64.b64decode(SERVER).decode(), "vreme?")
    return 0
