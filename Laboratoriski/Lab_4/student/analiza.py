"""
НИВО 1 — анализа на програми.        Тест: python -m unittest test_nivo1 -v

Вие пишувате: dekodiraj(), staticka(), dinamicka() и specifikacija().
Помошното е во sistem.py: IzmislenKompjuter, vcitaj_primerok, DOZVOLENO (спецификација) и POZNATI_LOSI_DOMENI (потписи).
"""
import ast
import base64

import sistem


def dekodiraj(tekst: str, dlabocina: int = 3) -> set:
    """TODO 1: сите текстови што може да се добијат од `tekst` со декодирање, до `dlabocina` пати по ред.

    Три начини на криење:
      - base64            base64.b64decode(tekst, validate=True)
      - hex               bytes.fromhex(tekst)
      - обратен редослед  tekst[::-1]
    Раскриениот текст се прифаќа само ако е читлив: најмалку 4 знаци и сите се печатливи ASCII знаци
    (код од 32 до 126). Иначе тоа не е вистинско декодирање, па се отфрла. Грешките при декодирање
    (ValueError, UnicodeDecodeError) значат дека текстот не е кодиран на тој начин.
    Вратете ги само РАСКРИЕНИТЕ текстови, без самиот `tekst`.
    """
    def citliv(t):
        return len(t) >=4 and all(32 <= ord(z) <= 126 for z in t)
    #ord(z) го дава ASCII кодот на знакот. 32–126 се букви, бројки и знаци што се печатат.

    rezultat=set()
    tekovni=[tekst]
    for _ in range(dlabocina):
        sledni=[]
        for t in tekovni:
            obidi=[]
            try:    #ova e za base64 nachinot
                obidi.append(base64.b64decode(t, validate=True).decode()) 
                #b64decode враќа бајти, а .decode() ги претвора во текст. validate=True значи: ако има знак што не е base64, фрли грешка.  
            except(ValueError, UnicodeDecodeError):
                pass
            #isto e i za hex
            try:
                obidi.append(bytes.fromhex(t).decode()) #ako t ne e hex, fromhex frla ValueError
            except(ValueError, UnicodeDecodeError):
                pass
            obidi.append(t[::-1]) #no vo obraten redosled, ne mozhe da padne, pa nema try
            for d in obidi:
                if citliv(d) and d not in rezultat:
                    rezultat.add(d)
                    sledni.append(d)
        tekovni=sledni
    rezultat.discard(tekst)
    return rezultat
    #Статичката анализа го бара потписот како текст во програмата,
    #а малверот го крие со base64, hex или обратен редослед, понекогаш 
    # во повеќе слоеви. dekodiraj ги пробува трите декодирања слој по слој и 
    # ги задржува само читливите 
    # резултати, за да не прифати случајни бајти како текст.

def staticka(izvor: str) -> set:
    """TODO 2: статичка анализа: програмата се разгледува, но не се пушта.

    `izvor` е изворниот текст на програмата. Земете ги сите текстуални константи (ast.parse, па
    ast.walk и ast.Constant чија вредност е str). За секоја проверете дали (самата или некое нејзино
    декодирање од dekodiraj) содржи некој потпис од sistem.POZNATI_LOSI_DOMENI.
    Вратете го множеството потписи што се најдени (празно ако нема).
    """
    najdeni = set()
    drvo = ast.parse(izvor)
    for jazol in ast.walk(drvo):
        if isinstance(jazol, ast.Constant) and isinstance(jazol.value, str):
            kandidati = {jazol.value} | dekodiraj(jazol.value)
            #so | kje gji zeme elementite od dvete mnozhestva
            for p in sistem.POZNATI_LOSI_DOMENI:
                if any(p in t for t in kandidati):
                    najdeni.add(p)
    return najdeni
    #Статичката анализа ја разгледува програмата без да ја пушти. 
    # Со ast се вадат сите текстови во неа, секој се пробува да се
    # декодира и се бара познат лош домен (потпис). Така наоѓа 
    # и домени скриени со base64, hex или обратен редослед. 
    # Но не ги наоѓа оние што програмата ги составува дури додека 
    # работи, на пример со chr() или со спојување на парчиња текст.

def dinamicka(pateka: str) -> list:
    """TODO 3: динамичка анализа: програмата се пушта во изолирана околина и се бележи што прави.

    Вчитајте ја со sistem.vcitaj_primerok(pateka), пуштете ја glavna(...) врз нов IzmislenKompjuter
    и вратете ја листата од неговиот `dnevnik` (парови: дејство, цел).
    Внимавајте: некои програми се однесуваат различно ако мислат дека ги анализираат.
    """
    #programata e vo datotka pa prvo se vchituva so sistem.vcitaj, taa vrakja modul
    modul = sistem.vcitaj_primerok(pateka)
    probniot = sistem.IzmislenKompjuter(ime='ASUS-Marina')
    modul.glavna(probniot)  #bidejki vrakja modul, funkcijata se pushta so modul.glavna
    return list(probniot.dnevnik)
    #Динамичката анализа ја пушта програмата на измислен компјутер и 
    # ги бележи сите дејства. Компјутерот мора да изгледа вистински, бидејќи 
    # малверот може да провери дали е во sandbox (на пример по името на компјутерот) 
    # и тогаш да се преправа дека е чист


# za sekoja namena odnapred se znae shto programata SMEE da pravi,
#se drugo e prekrshok bez razlika kako e napishana programata i dali malverot e poznat
#zatoa se koristi OTKRIVANJE PO SPECIFIKACIJA
#fakja malver shto nikoj dosega ne go videl
def specifikacija(namena: str, dejstva) -> list:
    """TODO 4: специфицирано однесување: што од направеното не е дозволено за таа намена.

    Дозволеното е sistem.DOZVOLENO[namena] (множество парови). Вратете ги дејствата што не се во
    него, по ист редослед како во `dejstva`. Непозната намена: ништо не е дозволено.
    """
    dozvoleno = sistem.DOZVOLENO.get(namena, set())
    #ako namenata ja nema, prazno mnozhestvo, znachi nishto ne e dozvoleno
    #i sekoe dejstvo e prekrshok
    return [d for d in dejstva if d not in dozvoleno]
