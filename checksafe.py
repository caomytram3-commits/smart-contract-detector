# check_safe.py -- chay tu thu muc goc du an: python check_safe.py
import os

import pandas as pd

d = pd.read_csv(os.path.join("dataset", "processed", "dataset.csv"))
pattern = r"\.call|\.send\(|\.transfer\(|\.delegatecall|\.callcode"
d["has_call"] = d["code"].astype(str).str.contains(pattern, regex=True)

g = d.groupby("label")["has_call"].agg(["sum", "count", "mean"])
print(g.round(3))

safe = d[(d.label == "Safe") & d.has_call]
print()
print("Safe co call/send/transfer:", len(safe))
print(safe["file"].tolist())