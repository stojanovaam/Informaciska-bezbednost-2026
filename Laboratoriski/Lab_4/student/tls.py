"""
НИВО 2 — шифриран сообраќај.        Тест: python -m unittest test_nivo2 -v

Вие пишувате: zapisi(), ime_na_server(), neramnomernost() и redovni_javuvanja(), и го одредувате PRAG.
"""
import statistics

MIN_VRSKI = 8        # помалку врски од ова не се доволни за заклучок
PRAG = 0.5          # TODO 9: ставете број (на пример 0.4) откако ќе ја разгледате табелата од `python app.py nivo2`
#pragot mora da e nad 0.17 za da go fati vtoriot malver
# i pod 2.47 za da ne alarmira za chovek
# testot 12 proveruva ushte 2 veshtachki sluchai,
#malver so docnenje -> okolu 0.20
#i obichen soobrakjaj -> 0.89 znachi sigurnosen prag e megju 0.2 i 0.9

def zapisi(bajti: bytes) -> list:
    """TODO 5: ги дели бајтите на TLS записи. Враќа листа од (tip, sodrzina).

    Секој запис има заглавје од 5 бајти: tip (1 бајт), верзија (2 бајта), должина (2 бајта, големо-крајно),
    па толку бајти содржина. Ако последниот запис е недовршен (нема доволно бајти), не се враќа.
    tip е цел број (22 = Handshake, 23 = ApplicationData, ...), sodrzina е bytes.
    """
    lista_zapisi=[] #se sobiraat zapisite, (tip,sodrzhina)
    i=0
    while i + 5 <= len(bajti):  #dali ima barem 5 bajti za celo zaglavje
        tip = bajti[i]  # bajt = (22 ->znachi handshake, 23 -> znachi applicationData), toa se misli pod bajti[i]
        dolzina = int.from_bytes(bajti[i+3:i+5], "big")
        if i + 5 + dolzina > len(bajti):    #sodrzhinata bi zavrshla na krajot na bajtite
            break                           #nedovrshen zapis, ne go vrakjame
        lista_zapisi.append((tip, bajti[i + 5 : i + 5 + dolzina]))
                            #sodrzhinata e vednash po zaglavjeto
        i += 5 + dolzina      #skokni na pochetok na sleden zapis
    return lista_zapisi

def ime_na_server(hello: bytes):
    """TODO 6: од првиот запис (ClientHello) го вади името на серверот. Ако го нема, враќа None.

    Распоредот е опишан во ZADACA.md (одделот „Што треба да знаете“, точка 2).
    Забелешка: додатоците (extensions) не се по ист редослед во секоја врска.
    """
    z = zapisi(hello)             #se deli na TLS zapisi
    if not z or z[0][0] != 22:      #nema zapisi ili prviot ne e Handshake
        return None
    p=z[0][1]                   #sodrzhinata na prviot zapis = ClientHello
    if len(p) < 38 or p[0]!=1:      #1 = tip na poraka ClientHello
        return None

    i = 4 + 2 + 32          #preskokni tip+dolzhina(4), verzija (2), random(32)
    i += 1 + p[i]           #session id: 1 bajt dolzhina + tolku bajti
    i += 2 + int.from_bytes(p[i:i+2], "big")    #shifri: 2 bajti dolzhina + tolku bajti
    i += 1 + p[i]       #kompresija: 1 bajt dolzhina + bajti
    kraj = i + 2 + int.from_bytes(p[i:i+2], "big")  #kade zavrshuvaat dodatocite
    i += 2                  #preskokni ja vkupnata dolzhina na dodatocite

    while i + 4 <= kraj:        #odi dodatok po dodatok
        tip = int.from_bytes(p[i:i + 2], "big")
        n = int.from_bytes(p[i + 2:i + 4], "big")
        podatoci = p[i+4:i+4+n]
        if tip == 0:        # 0 = server_name(SNI)
            # lista(2)  - tip na ime (1) - dolzhina na ime (2) - ime
            dolzina_ime = int.from_bytes(podatoci[3:5],"big")   #zatoa e od 3 do 5
            return podatoci[5:5 + dolzina_ime].decode()
        i += 4 + n  #premni na sleden dodatok
    return None #nema SNI(vrska direktno vo IP adresa)

    #ClientHello ne e shifriran, zatoa se preskoknuvaat polinja so poznata ili zapishana dolzhina
    # odnosno random, session_id, shifri i kompresija, pa se pominuvaat dodatocite
    #i se bara onoj dodatok so tip 0, toa e imeto na serverot SNI,
    #ako go nema klientot se povrzal direktno na IP adresa

def neramnomernost(momenti) -> float:
    """TODO 7: колку се нерамномерни интервалите меѓу врските = стандардно отстапување / просек.

    `momenti` е листа од времиња во секунди (може да не се подредени). Интервалите се разликите меѓу
    соседните времиња, откако ќе се подредат.
    Користете statistics.pstdev и statistics.mean. Со помалку од 3 времиња, или ако просекот е 0,
    вратете float("inf") (нема заклучок).
    """
    momenti = sorted(momenti)   #podreduvanje na vreminjata
    if len(momenti) < 3:        #pomalku od 3 vrski-> nema zakluchok
        return float("inf")
    intervali = [b - a for a, b in zip(momenti, momenti[1:])]
    #tuka se naogjaat pauzite megju sosednite vrski koi pauzi se proveruvat
    prosek = statistics.mean(intervali)
    if prosek == 0:     #site vrski vo ist moment -> ne mozhe da se deli -> nema zakluchok
        return float("inf")
    return statistics.pstdev(intervali) / prosek

    #malverot chesto se javuva kaj svojot softver na ednakvi intervali, pr. na sekoi 60sekundi
    #chovek ne prelstuva taka pa zatoa ovaa anomalija se narekuva beaconing
    #zatoa i se merat neramnite pauzi megju vrskite
    #pa ovaa funkcija
    #se odreduvaat vreminjata na vrskite, se presmetuvaat pauzite megju niv
    #i se delat so standardnoto otstapuvanje po prosek
    #blisku do 0 -> rechisi ednakvi pauza -> somnitelno(mashina)
    #okolu 1 ili povekje -> nema nepravilni pauzi -> chovek
    #ako se premalku podatoci ili prosek 0 koj nemozhe da se deli, se vrakja beskonechnost->nema zakluchok

def redovni_javuvanja(momenti_po_ime: dict, doverlivi, prag: float, min_vrski: int = MIN_VRSKI) -> set:
    """TODO 8: кои имиња на сервери се јавуваат премногу редовно, како малвер што „се јавува дома“.

    momenti_po_ime   речник {име: листа од времиња во секунди}
    doverlivi        имиња на познати услуги што се јавуваат редовно: тие никогаш не се сомнителни
    Сомнително е име со најмалку `min_vrski` врски и нерамномерност СТРОГО помала од `prag`.
    """
    somnitelni = set()
    for ime, momenti in momenti_po_ime.items(): #za sekoj server i negovite vreminja
        if ime in doverlivi:    #poznata chesna usluga pa preskokni ja
            continue
        if len(momenti) < min_vrski: #premalku vrski -> preskokni gji   
            continue
        if neramnomernost(momenti) < prag:  #premnogu redovno -> kako malver
            somnitelni.add(ime)     #zatoa dodado toj moment po ime vo somnitelni
    return somnitelni

    #za sekoe ime se presmetuva neramnomernosta na negovite vrski
    #somnitelno e ako ima dovolno vrski, ne e poznata doverliva usluga i e poredovno od pragot