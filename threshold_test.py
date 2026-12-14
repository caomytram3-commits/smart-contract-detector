"""Chay that mo hinh + Pattern tren test_benchmark_all va quet nguong. Chay tu thu muc goc du an."""
import os, sys, glob
sys.path[:0] = ["ml", "."]
import joblib, matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt
import pandas as pd
from features import KeywordCounts, strip_comments  # noqa: F401
from preprocess import preprocess_code
from detector import PatternDetector

pipe = joblib.load("models/pipeline.pkl")
safe = list(pipe.named_steps["rf"].classes_).index("Safe")
ref = pd.read_csv("benchmark_results_test_benchmark_all.csv").set_index("file")

rows = []
for path in sorted(glob.glob("test_benchmark_all/*.sol")):
    name = os.path.basename(path)
    raw = open(path, encoding="utf-8", errors="ignore").read()
    s_ml = 1 - pipe.predict_proba([preprocess_code(raw)])[0][safe]
    s_pm = float(len(PatternDetector.detect(strip_comments(raw))) > 0)
    rows.append((name, ref.truth[name] != "Safe", s_ml, 0.8 * s_ml + 0.2 * s_pm))
df = pd.DataFrame(rows, columns=["file", "vulnerable", "ML", "Hybrid"])

out = []
for t in [0.30, 0.35, 0.40, 0.45, 0.50, 0.55, 0.60, 0.65, 0.70]:
    for mode in ["ML", "Hybrid"]:
        p, y = df[mode] >= t, df.vulnerable
        tp, fp, fn, tn = (p & y).sum(), (p & ~y).sum(), (~p & y).sum(), (~p & ~y).sum()
        out.append(dict(threshold=t, mode=mode, TP=tp, FP=fp, FN=fn, TN=tn,
                        accuracy=(tp + tn) / len(df), precision=tp / (tp + fp),
                        recall=tp / (tp + fn), f1=2 * tp / (2 * tp + fp + fn)))
res = pd.DataFrame(out).round(4)
res.to_csv("threshold_results.csv", index=False)
print(f"So file: {len(df)} ({df.vulnerable.sum()} co lo hong)")
print(res.to_string(index=False))

h = res[res["mode"] == "Hybrid"]
for m in ["precision", "recall", "f1"]:
    plt.plot(h.threshold, h[m] * 100, marker="o", label=m.capitalize())
plt.axvline(0.5, ls="--", c="gray")
plt.xlabel("Ngưỡng"); plt.ylabel("%"); plt.title("Hybrid 80/20 theo ngưỡng"); plt.legend(); plt.grid(alpha=.3)
plt.tight_layout(); plt.savefig("threshold_results.png", dpi=200)