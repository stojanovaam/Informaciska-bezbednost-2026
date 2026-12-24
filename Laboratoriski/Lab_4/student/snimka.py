"""
Овој дел не го менувајте: ги чита TLS врските од vrski.jsonl.

Секоја врска е еден ред: време, цел (адреса:порта), првиот запис што го праќа клиентот (ClientHello, во hex),
како и големините на записите со податоци во двете насоки.
"""
import json
from dataclasses import dataclass
from datetime import datetime


@dataclass(frozen=True)
class Vrska:
    vreme: datetime
    cel: str
    hello: bytes        # првите бајти од клиентот: еден TLS запис (ClientHello)
    gore: list          # големини на записите клиент → сервер
    dolu: list          # големини на записите сервер → клиент


def vcitaj_vrski(pateka) -> list:
    vrski = []
    with open(pateka, encoding="utf-8") as f:
        for red in f:
            d = json.loads(red)
            vrski.append(Vrska(vreme=datetime.fromisoformat(d["vreme"]), cel=d["cel"],
                               hello=bytes.fromhex(d["hello"]), gore=d["gore"], dolu=d["dolu"]))
    return vrski
