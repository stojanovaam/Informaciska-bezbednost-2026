"""
НИВО 1 — signature IDS.        Тест: python -m unittest test_nivo1 -v

Вие пишувате: normaliziraj(), четири од петте потписи во POTPISI и otkrij().
Потписот SQLI-OR е готов: разгледајте го како пример.
"""
import potpisi
import re
import urllib.parse


#normaliziranje e pretvoranje na site razlichni oblici na ist tekst vo eden edinstven kanonski oblik,
#pred da se sporeduva so potpisite
def normaliziraj(tekst: str) -> str:
    """TODO 1: доведете ја патеката во канонска форма, за сите записи на ист напад да изгледаат исто.
    По ред:
      1. раскодирајте ја (urllib.parse.unquote_plus) повторно, додека не престане да се менува;
      2. SQL коментарите /* ... */ заменете ги со едно празно место;
      3. секоја низа од празни места, табови и нови редови заменете ја со едно празно место;
      4. претворете сè во мали букви.
    """
    #prvo so while pravi raskodiranje na tesktot, odnosno site %27, %2527 (url kodovi)
    #shto se vmetnati vo tekstot stanuvaat obichni originalni znaci odnosno %brojka -> znak, + ' ; -> stauva prazno mesto
    while True:
        novo = urllib.parse.unquote_plus(tekst)     #unquote_plus go raskodira tekstot
        if novo == tekst:                           #ako e dojdeno do moment da go ima celosno raskodirano zborot, togash break
            break
        #inaku ne e seushte raskodiran pa go vrti vo ciklus dodeka ne go pretvori vo originalen znak
        tekst = novo

    #bara sql komentar /* ... */ nekade vo nizata zborovi i go pretvora vo prazno mesto
    tekst = re.sub(r"/\*.*?\*/", " ", tekst, flags=re.DOTALL)
    
    #bara povekje prazni mesta kako %09 -> tab povekje prazni -> gji pretvora vo 1 prazno mesto
    tekst = re.sub(r"\s+", " ", tekst) 

    # gji vrakja site zborovi vo tekstot so mali bukvi, i normalizirani(spremni za potpisi)
    return tekst.lower()


# ГОТОВ ПРИМЕР: "SQLI-OR" фаќа   ' or '1'='1     ' or 1=1     " or "a"="a     ') or ('1'='1
#     ['"]              наводник: ' или "
#     \)?               по него може да има затворена заграда
#     \s*or\s+          зборот or
#     \(?\s*            може да има отворена заграда
#     ['"]?(\w+)['"]?   левата страна на условот; групата (\w+) ја памети вредноста
#     \s*=\s*           знакот =
#     ['"]?\1           ИСТАТА вредност како во групата, затоа условот е секогаш точен
#
# TODO 2: додајте ги останатите ЧЕТИРИ потписи. Клуч = ознака на потписот, вредност = re.compile(...).
# Изразите се применуваат врз НОРМАЛИЗИРАНИОТ текст (мали букви, едно празно место).
#   "SQLI-UNION"  union select   или   union all select
#   "TRAV"        излегување од папката: ../  или  ..\
#   "XSS"         <script otvaranje na script oznaka | ili
#                 javascript: javascript vo link so :    pa pak |
#                 <\w+[^>]*\bon\w+\s*=   ova e nastan vnatre vo oznaka i se misli pr. pri image elementot
#                 se vrakja onerror koga slikata nesaka da se vchita
#   "CMD"         (?: neshto) grupira povekje izrazi bez da zachuvuva posebna grupa
#                 ; bara tocka-zapirka
#                 | vo regex znachi ILI (or)
#                 \| Мора да има \ бидејќи самиот | има посебно значење во regex.
#                 | povtorno OR
#                 && oznachuva &&
POTPISI: dict = {
    "SQLI-OR": re.compile(r"""['"]\)?\s*or\s+\(?\s*['"]?(\w+)['"]?\s*=\s*['"]?\1"""),
    #poznat napad koi koristi SQL kveri koe sekogash vrakja pozitiven rezultat
    #odnosno ' or '1'='1 dodeka od drugata strana na OR uslovot mozhe da e bilo shto
    # izvrshuvachot na SQL kverito ne znae deka toa e napad i koga kje vidi
    # bilo_shto ILI True sekogash vrakja True odnosno kje go izvrshi
    # i prakjanjeto na podatocite do napagjachot ako toa e navedeno posle uslovot
    #so koristenje na shablonov kaj takvi baranja prosledeni vo tekstot na URL patekata 
    # se aktivira ALARM
    "SQLI-UNION": re.compile(r"union\s+(all\s+)?select"),
    #aktivira alarm pri napad kade vo parametarot se koristi tekst koj e
    #SQL kveri koe so Unija spojuva rezultati od dve prashanja, i kje gji vrati tabelite koi napagjachot gji bara,
    #pa taka sekogash koga vo parametarot se koristi UNION SELECT, UNION ALL SELECT od SQL naredbite
    # ovoj shablon ja fakja naredbata vo q parametarot i aktivira alarm 
    "TRAV": re.compile(r"\.\.[/\\]"),    
    #aktivira alarm pri napad kade napagjachot saka preku izleguvanje od momentalnata papka
    #i pristap do nekoja druga papka pasw ili users, da dobie kompirimitirachki podatoci
    #napadot go pravi taka shto na parametarot q mu predava q='../../' pateka so koja se nasochuva
    #do patekata koja mu treba
    "XSS": re.compile(r"<script|javascript:|<\w+[^>]*\bon\w+\s*="),
    #aktivira alarm pri napad kade se vmetnuva tekst vo HTML struktura i takov tekst
    #se isprakja kako parametar q do prelistuvachot na zhrtvata, prelistuvachot go izvrshuva
    #kako kod baranjeto, ja dobiva sesijata i cookieto, i go prakja na napagjachot(neznaejki deka prakja)
    "CMD": re.compile(r"(?:;|\||&&)\s*(?:cat|ls|id|whoami|wget|curl|rm)\b"),
    #koga vo url patekata se prakja tekst na stranica koja pinguva, najchesto taa strana
    #gji chita komandite kako posebni po koristenje na ; ili | ili &&, i po ping <ip_adresa> sleduva ;
    #a po ; sleduva nova komanda koja e listanje, prikazhuvanje na nedozvoleni podatoci ili prsitap do niv
    #pa ovoj shablon pregleduva bilo kade vo patekaata kade ima razdvojuvach ; posle koi sledi komanda cat, ls, wget
    #ako se sovpadne aktivira ALARM
}

#funkcija koja za edna pateka treba da kazhe koi potpisi alarmiraat deka se izveduva napad
def otkrij(pateka: str) -> set[str]:
    """TODO 3: вратете го множеството ознаки на сите потписи што се совпаѓаат со нормализираната патека."""
    pateka = normaliziraj(pateka)   #prvo se chisti patekata so funkcijata normaliziraj, se pravi raskodiranje, trgaat komentari, prazni mesta
    return {id_ for id_, izraz in POTPISI.items() if izraz.search(pateka)}
    #pravi for ciklus koj vrti niz rechnikot od POTPISI kade
    #  KLUCH  e oznakata (shablonot) na potpis
    #  VREDNOST e samiot shablon po koj se otrkiva napadot
    # vo for ciklusot id_ e kluchot, oddeka izraz e vrednosta
    # vo sekoj ciklus od for-ot se pravi izraz.search(pateka)
    # odnosno bara sovpagjanje na shablonot(izraz) vo patekata shto e normalizirana
    #ako ima sovpagjanje go stava vo set mnozhestvo
    #ovaa funkcija vrakja set mnozhestvo bidejki eden red mozhe da aktivira povekje potpisi(shabloni za alarm)
