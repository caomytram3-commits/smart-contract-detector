"""
evaluate_extra.py - Chay SAU evaluate.py. Doc results/predictions.csv va tinh them:
  1) Chi so NHI PHAN (co loi / khong loi): Acc, Precision, Recall, F1, FN, FP
  2) Recall theo tung lop (dung nhan) va (co bao loi)
  3) Co che bat dong -> can ra soat thu cong (REVIEW)

Chay:  python evaluate_extra.py            (tap test_benchmark)
       python evaluate_extra.py _test_benchmark_synth   (tap khac, dung dung hau to TAG)
"""
import sys
import pandas as pd
from sklearn.metrics import (accuracy_score, precision_score,
                             recall_score, f1_score, confusion_matrix)

TAG = sys.argv[1] if len(sys.argv) > 1 else ""
df = pd.read_csv(f"results/predictions{TAG}.csv")
VULN = ["Reentrancy", "Access_Control", "Timestamp", "Tx_Origin"]
MODES = ["pattern", "ml", "hybrid"]


def is_v(x):
    return x in VULN          # nhan la/None/'Safe' deu tinh la KHONG co loi


for m in MODES + ["true"]:
    df[m + "_v"] = df[m].map(is_v)

print(f"N = {len(df)} | so file co loi that: {int(df['true_v'].sum())}, "
      f"an toan that: {int((~df['true_v']).sum())}")

# ---------- 1) Nhi phan ----------
print("\n=== BANG 1: Nhi phan (co loi / khong loi) ===")
print(f"{'Che do':<10}{'Acc':>8}{'Prec':>8}{'Recall':>8}{'F1':>8}{'TP':>5}{'FN':>5}{'FP':>5}{'TN':>5}")
for m in MODES:
    yt, yp = df["true_v"], df[m + "_v"]
    tn, fp, fn, tp = confusion_matrix(yt, yp, labels=[False, True]).ravel()
    print(f"{m:<10}{accuracy_score(yt, yp):>8.4f}{precision_score(yt, yp, zero_division=0):>8.4f}"
          f"{recall_score(yt, yp, zero_division=0):>8.4f}{f1_score(yt, yp, zero_division=0):>8.4f}"
          f"{tp:>5}{fn:>5}{fp:>5}{tn:>5}")

# ---------- 2) Recall theo lop ----------
print("\n=== BANG 2: Recall theo lop ===")
print("(a) Dung dung nhan lop")
print(f"{'Che do':<10}" + "".join(f"{c:>16}" for c in VULN))
for m in MODES:
    cells = []
    for c in VULN:
        sub = df[df["true"] == c]
        cells.append(f"{(sub[m] == c).mean():>16.3f}" if len(sub) else f"{'n/a':>16}")
    print(f"{m:<10}" + "".join(cells))
print("(b) Co bao loi (bat ky nhan loi nao)")
print(f"{'Che do':<10}" + "".join(f"{c:>16}" for c in VULN))
for m in MODES:
    cells = []
    for c in VULN:
        sub = df[df["true"] == c]
        cells.append(f"{sub[m + '_v'].mean():>16.3f}" if len(sub) else f"{'n/a':>16}")
    print(f"{m:<10}" + "".join(cells))
print("So file moi lop:", df["true"].value_counts().to_dict())

# ---------- 3) Bat dong / ra soat ----------
df["status"] = "LOW"
df.loc[df["ml_v"] & df["pattern_v"], "status"] = "HIGH"
df.loc[df["ml_v"] != df["pattern_v"], "status"] = "REVIEW"

print("\n=== BANG 3: Ma tran quyet dinh (ML x Pattern) ===")
print(pd.crosstab(df["ml_v"].map({True: "ML=Loi", False: "ML=An toan"}),
                  df["pattern_v"].map({True: "PM=Loi", False: "PM=An toan"})))
print("\nTrang thai:", df["status"].value_counts().to_dict())

ml_wrong = df[df["ml"] != df["true"]]
print(f"\nML du doan sai: {len(ml_wrong)} file; "
      f"trong do bi gan co REVIEW: {int((ml_wrong['status'] == 'REVIEW').sum())}")
ml_fn = df[df["true_v"] & ~df["ml_v"]]
print(f"ML bo sot loi (FN): {len(ml_fn)} file; Hybrid vot lai (Pattern phat hien): "
      f"{int(ml_fn['pattern_v'].sum())}")
safe = df[~df["true_v"]]
print(f"CHI PHI - file an toan that bi gan: REVIEW = {int((safe['status'] == 'REVIEW').sum())}, "
      f"HIGH = {int((safe['status'] == 'HIGH').sum())} / {len(safe)} file an toan")

print("\nCac file ML sai (de dua vao phan tich loi):")
print(ml_wrong[["file", "true", "ml", "pattern", "hybrid", "status"]].to_string(index=False))