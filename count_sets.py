import pandas as pd
d = pd.read_csv("benchmark_results_test_benchmark_all.csv", encoding="utf-8-sig")
d["bo"] = d["file"].str.startswith("v2_").map({True: "B", False: "A"})
print(pd.crosstab(d["truth"], d["bo"], margins=True))
t = pd.read_csv("dataset.csv", encoding="utf-8-sig")
print("dataset.csv:", len(t), "dòng | cột:", t.columns.tolist())
for c in t.columns:
    if c.lower() in ("label", "nhan", "class", "y", "target"):
        print(t[c].value_counts())
