"""
Kiểm tra mẫu 'gần trùng' trong dataset.csv (ví dụ file sinh tự động từ cùng một khuôn)
và chạy CV theo NHÓM để có ước lượng không bị thổi phồng.

Chạy từ thư mục gốc dự án:  python ml/check_near_duplicates.py
"""
import os
import sys

import numpy as np
import pandas as pd
from scipy.sparse.csgraph import connected_components
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import StratifiedGroupKFold, cross_validate
from sklearn.pipeline import FeatureUnion, Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import KeywordCounts, normalize, strip_comments  # noqa: E402

DATASET = os.path.join("dataset", "processed", "dataset.csv")
THRESH = 0.90  # hai mẫu có cosine >= ngưỡng này được coi là cùng một "khuôn"

df = pd.read_csv(DATASET)
df["code"] = df["code"].astype(str)
df["label"] = df["label"].astype(str)
print(f"[*] {len(df)} mẫu\n")

# 1. Độ giống nhau với mẫu gần nhất (cùng nhãn hoặc khác nhãn đều tính)
vec = TfidfVectorizer(ngram_range=(1, 2), max_features=5000)
X = vec.fit_transform(df["code"])
sim = cosine_similarity(X)
np.fill_diagonal(sim, 0.0)
df["nn_sim"] = sim.max(axis=1)

print("=== Độ giống với mẫu gần nhất, theo nhãn ===")
summary = df.groupby("label")["nn_sim"].agg(
    so_mau="count", trung_vi="median",
    ti_le_ge_090=lambda s: (s >= 0.90).mean(), ti_le_ge_095=lambda s: (s >= 0.95).mean())
print(summary.round(3).to_string())
print(f"\nTỉ lệ toàn bộ mẫu có bản gần trùng (>= {THRESH}): {(df.nn_sim >= THRESH).mean():.1%}")

# 2. Gom nhóm các mẫu gần trùng
n_groups, groups = connected_components(sim >= THRESH, directed=False)
df["group"] = groups
print(f"\nSố nhóm 'khuôn' (ngưỡng {THRESH}): {n_groups} nhóm từ {len(df)} mẫu")
print(df.groupby("label")["group"].nunique().rename("so_nhom").to_string())

# 3. CV theo nhóm: mẫu cùng khuôn luôn nằm cùng một fold
def build_pipeline():
    feats = FeatureUnion([
        ("tfidf", TfidfVectorizer(preprocessor=normalize, max_features=5000, ngram_range=(1, 2))),
        ("kw", KeywordCounts()),
    ])
    return Pipeline([("features", feats),
                     ("rf", RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1))])

print("\n=== CV 5-fold THEO NHÓM (ước lượng không bị thổi phồng) ===")
try:
    cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
    res = cross_validate(build_pipeline(), df["code"], df["label"], groups=df["group"], cv=cv,
                         scoring=["accuracy", "precision_macro", "recall_macro", "f1_macro"])
    for m in ["accuracy", "precision_macro", "recall_macro", "f1_macro"]:
        v = res[f"test_{m}"]
        print(f"    {m:16s}: {v.mean() * 100:.2f}% (± {v.std() * 100:.2f}%)")
    print("\nSo sánh: CV thường của bạn là 91.54% (± 4.25%).")
except Exception as e:
    print(f"[!] Không chạy được CV theo nhóm: {e}")