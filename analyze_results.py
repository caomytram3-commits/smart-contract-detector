import pandas as pd, sys

CSV = "benchmark_results_test_benchmark_all.csv"
df = pd.read_csv(CSV, encoding="utf-8-sig")
print("Số dòng:", len(df))
print("CỘT:", df.columns.tolist())
print(df.head(3).to_string())

def pick(*keys):
    for c in df.columns:
        if any(k in c.lower() for k in keys):
            return c
    return None

COL_FILE = pick("file", "name", "tệp")
COL_ML = pick("ml_risk", "ml risk", "risk", "ml_score")
COL_PM = pick("pattern")
print("Dò được:", COL_FILE, COL_ML, COL_PM)
if None in (COL_FILE, COL_ML, COL_PM):
    sys.exit("Không dò được cột. Gửi tôi phần in ở trên.")

df["S_ML"] = pd.to_numeric(df[COL_ML].astype(str).str.replace("%", ""), errors="coerce")
if df["S_ML"].max() > 1:
    df["S_ML"] = df["S_ML"] / 100

def to_pm(v):
    s = str(v).strip().lower()
    return 0 if s in ("", "0", "0.0", "false", "safe", "none", "nan") else 1
df["S_PM"] = df[COL_PM].map(to_pm)

df["y"] = (df["truth"].astype(str).str.lower() != "safe").astype(int)
print("Số tệp:", len(df), "| Vuln:", int(df.y.sum()), "| Safe:", int((df.y == 0).sum()))

EPS = 1e-9
def hybrid(w):
    return ((w * df.S_ML + (1 - w) * df.S_PM) >= 0.5 - EPS).astype(int)

rows = []
for w in [0.6, 0.7, 0.75, 0.8, 0.85, 0.9]:
    p = hybrid(w)
    tp = int(((p == 1) & (df.y == 1)).sum()); fp = int(((p == 1) & (df.y == 0)).sum())
    fn = int(((p == 0) & (df.y == 1)).sum()); tn = int(((p == 0) & (df.y == 0)).sum())
    prec = tp / (tp + fp); rec = tp / (tp + fn)
    rows.append([f"{int(w*100)}/{round((1-w)*100)}", (tp+tn)/len(df), prec, rec,
                 2*prec*rec/(prec+rec), fp, fn])
print("\nBANG D.5")
print(pd.DataFrame(rows, columns=["ML/PM", "Acc", "Prec", "Rec", "F1", "FP", "FN"]).round(4).to_string(index=False))

df["S_H"] = 0.8 * df.S_ML + 0.2 * df.S_PM
cols = [COL_FILE, "y", "S_ML", "S_PM", "S_H"]
print("\nPM=1, S_ML>=0.625, loi that:")
print(df[(df.S_PM == 1) & (df.S_ML >= 0.625) & (df.y == 1)][cols].head().to_string(index=False))
print("\nPM=0, S_ML>=0.625, loi that:")
print(df[(df.S_PM == 0) & (df.S_ML >= 0.625) & (df.y == 1)][cols].head().to_string(index=False))
print("\nPM=0, S_ML<0.625, Safe that:")
print(df[(df.S_PM == 0) & (df.S_ML < 0.625) & (df.y == 0)][cols].head().to_string(index=False))

H = hybrid(0.8)
flag = ((df.S_PM == 1) & (H == 0)) | ((df.S_ML >= 0.35) & (df.S_ML <= 0.65))
q = df[flag].copy()
q["ly_do"] = ["(i)" if (a == 1 and h == 0) else "(ii)" for a, h in zip(q.S_PM, H[flag])]
q["ML_dung"] = ((q.S_ML >= 0.5).astype(int) == q.y)
print(f"\nBANG D.6: {int(flag.sum())}/{len(df)} = {flag.mean():.1%}")
print(q[cols + ["ly_do", "ML_dung"]].to_string(index=False))
