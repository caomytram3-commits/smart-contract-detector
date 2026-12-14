import pandas as pd
p = r"dataset\processed\dataset_clean.csv"
t = pd.read_csv(p, encoding="utf-8-sig")
print("Số dòng:", len(t))
print("Cột:", t.columns.tolist())
col = next((c for c in t.columns if c.lower() in ("label","nhan","class","y","target")), None)
print("Cột nhãn:", col)
if col:
    print(t[col].value_counts())
