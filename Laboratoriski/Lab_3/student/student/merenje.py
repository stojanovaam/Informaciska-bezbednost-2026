"""
НИВО 2 — колку греши детекторот за различни прагови?        python merenje.py

Пополнете matrica() и metriki(). Табелата што се печати ја препишувате во ODGOVORI.md.
"""
import anomalija

# Обележани податоци: колку неуспешни најави имало во еден прозорец од еден извор.
NORMALNI = [1] * 430 + [2] * 60 + [3] * 10                       # нормални прозорци
NAPADI = [3] * 5 + [4] * 5 + [6] * 10 + [12] * 10 + [40] * 10    # прозорци со напад
KOEFICIENTI = (1, 2, 3, 5, 8)

#matrica meri kolku tochno detektorot gji klasificira podatocite
def matrica(prag_: float, normalni, napadi) -> tuple[int, int, int, int]:
    """TODO: аларм има кога бројот е строго поголем од prag_. Вратете (tp, fp, fn, tn):
      tp = напади со аларм      fp = нормални со аларм
      fn = напади без аларм     tn = нормални без аларм
    """
    tp = sum(1 for b in napadi if b>prag_)
    fn = len(napadi) - tp
    fp = sum(1 for b in normalni if b > prag_)
    tn = len(normalni) - fp
    return tp, fp, fn, tn

#metriki presmetuva kolku e uspeshen detektorot vrz osnova na matricata
def metriki(tp: int, fp: int, fn: int, tn: int) -> tuple[float, float, float]:
        #gji zema tp,fp,fn i tn od matrica i vrakja tri pokazateli za uspeshnosta
    """TODO: вратете (TPR, FPR, precision) како броеви од 0 до 1.
      TPR (recall) = tp / (tp + fn)       FPR = fp / (fp + tn)       precision = tp / (tp + fp)
    Ако некој именител е 0, таа вредност е 0.0.
    """
    tpr = tp / (tp + fn) if (tp + fn) else 0.0  #vrakja kolku od site napadi se vistinski otkrieni
    fpr = fp / (fp + tn) if (fp + tn) else 0.0  #vrakja kolku od normalnite napadi se lazhno alarmirani napadi
    preciznost = tp / (tp + fp) if (tp+fp) else 0.0 #vrakja kolku od site alarmi se vistinski napadi
    return tpr, fpr, preciznost

def main() -> None:
    print("  k |  праг | TP FP FN  TN |    TPR |   FPR | precision")
    for k in KOEFICIENTI:
        p = anomalija.prag(NORMALNI, k)     #se pregleduva kako strogosta koeficientot k vlijae na greshkite
        tp, fp, fn, tn = matrica(p, NORMALNI, NAPADI)
        tpr, fpr, preciznost = metriki(tp, fp, fn, tn)
        print(f"{k:3} | {p:5.2f} | {tp:2} {fp:2} {fn:2} {tn:3} | {tpr:6.1%} | {fpr:5.1%} | {preciznost:8.1%}")


if __name__ == "__main__":
    main()
