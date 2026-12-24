"""
НИВО 3 (А) — IPS: во патеката на сообраќајот.        Тест: python -m unittest test_nivo3 -v
"""


class IPS:
    """TODO 7.

    otkrij:     функција од патека → множество ознаки на потписи (вашата potpisi.otkrij)
    doverlivi:  IP адреси што никогаш не се блокираат (на пример DNS серверот)
    traenje:    колку секунди трае блокирањето на еден извор
    """

    def __init__(self, otkrij, doverlivi=(), traenje: int = 600):
        self.otkrij = otkrij
        self.doverlivi = set(doverlivi)
        self.traenje = traenje
        self.blokirani_do = {}          # ip → момент (секунди) до кога е блокиран

    def obraboti(self, zapis) -> str:
        """Вратете "PROPUSTI" или "FRLI" за едно барање (zapis.ip, zapis.pateka, zapis.vreme).

        По ред:
          1. ако изворот е блокиран во моментот на барањето → "FRLI"
             (блокадата трае точно traenje секунди од барањето што ја предизвикало);
          2. ако барањето се совпаѓа со потпис → "FRLI", а изворот се блокира, освен ако е доверлив;
          3. инаку → "PROPUSTI".
        Времето е zapis.vreme.timestamp().
        """
        t=zapis.vreme.timestamp()

        #izborot e vekje blokiran
        if zapis.ip in self.blokirani_do and t<self.blokirani_do[zapis.ip]:
            return "FRLI"

        #baranjeto se sovpagja so potpis
        if self.otkrij(zapis.pateka):
            if zapis.ip not in self.doverlivi:
                self.blokirani_do[zapis.ip] = t + self.traenje
            return "FRLI"

        #normalno baranje
        return "PROPUSTI"