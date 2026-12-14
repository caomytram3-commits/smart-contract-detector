import hashlib
import os
import re
import sys

import joblib
import matplotlib
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import (ConfusionMatrixDisplay, accuracy_score,
                             classification_report, confusion_matrix)
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import StratifiedGroupKFold, StratifiedKFold, cross_validate, train_test_split
from scipy.sparse.csgraph import connected_components
from sklearn.pipeline import FeatureUnion, Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from features import KeywordCounts, normalize, strip_comments  # noqa: E402
try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code

# dataset_clean.csv: đã loại các mẫu trùng/gần trùng với benchmark (do makeclean.py tạo)
DATASET = os.path.join("dataset", "processed", "dataset_clean.csv")
# Mọi thư mục benchmark cần kiểm tra rò rỉ với dữ liệu huấn luyện (thư mục không tồn tại sẽ bị bỏ qua)
BENCH_DIRS = ["test_benchmark_old_1794230695", "test_benchmark", "test_benchmark_v2"]


def norm_hash(code: str) -> str:
    """Băm code đã xóa comment + bỏ khoảng trắng, để phát hiện file trùng."""
    s = re.sub(r"\s+", "", strip_comments(code))
    return hashlib.md5(s.encode("utf-8", errors="ignore")).hexdigest()


def build_pipeline() -> Pipeline:
    feats = FeatureUnion([
        ("tfidf", TfidfVectorizer(preprocessor=normalize,
                                  max_features=5000, ngram_range=(1, 2))),
        ("kw", KeywordCounts()),
    ])
    return Pipeline([
        ("features", feats),
        ("rf", RandomForestClassifier(n_estimators=200, random_state=42, n_jobs=-1)),
    ])


if not os.path.exists(DATASET):
    raise FileNotFoundError(f"Không tìm thấy {DATASET}. Hãy chạy build_dataset.py trước.")

df = pd.read_csv(DATASET)
df["code"] = df["code"].astype(str)
df["label"] = df["label"].astype(str)

# 1. Loại mẫu trùng nhau (cùng code sau khi bỏ comment/khoảng trắng) để tránh rò rỉ train-test
df["h"] = df["code"].map(norm_hash)
before = len(df)
df = df.drop_duplicates(subset="h").reset_index(drop=True)
print(f"[*] Loại {before - len(df)} mẫu trùng, còn {len(df)} mẫu.")
print("[*] Số mẫu từng nhãn:\n", df["label"].value_counts(), sep="")

# 2. Kiểm tra các thư mục benchmark có trùng với dữ liệu train không
bench = set()
for bd in BENCH_DIRS:
    if not os.path.isdir(bd):
        print(f"[!] Bỏ qua {bd} (không tồn tại)")
        continue
    n_before = len(bench)
    for root, _, files in os.walk(bd):
        for f in files:
            if f.endswith(".sol"):
                with open(os.path.join(root, f), encoding="utf-8", errors="ignore") as fh:
                    # dataset.csv lưu mã đã qua preprocess_code, nên benchmark cũng phải qua bước đó
                    bench.add(norm_hash(preprocess_code(fh.read())))
    print(f"    {bd}: thêm {len(bench) - n_before} tệp mới (sau khử trùng giữa các bộ)")
overlap = bench & set(df["h"])
print(f"[*] File benchmark: {len(bench)} | trùng với dataset huấn luyện: {len(overlap)}")
if overlap:
    print("[!] CẢNH BÁO: benchmark có file nằm trong dataset => kết quả benchmark bị thổi phồng. "
          "Hãy loại các file này khỏi dataset.csv rồi train lại.")

X, y = df["code"], df["label"]

# Gom các mẫu gần trùng nhau trong chính dataset (cosine TF-IDF >= 0.90) thành nhóm, để CV và tách test
# không đặt hai mẫu "anh em" ở hai phía (nếu không, điểm CV/test bị lạc quan).
GROUP_COS = 0.90
_S = cosine_similarity(TfidfVectorizer(ngram_range=(1, 2)).fit_transform(X))
n_groups, groups = connected_components(_S >= GROUP_COS, directed=False)
_sizes = pd.Series(groups).value_counts()
print(f"[*] {len(X)} mẫu thuộc {n_groups} nhóm gần trùng (cosine >= {GROUP_COS}); "
      f"nhóm lớn nhất có {_sizes.iloc[0]} mẫu")

# 3. 5-fold CV: Pipeline tự fit TF-IDF riêng trên từng fold train (không rò rỉ)
print("\n[*] Stratified Group 5-fold CV (mẫu gần trùng luôn nằm cùng một fold)...")
cv = StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42)
scoring = ["accuracy", "precision_macro", "recall_macro", "f1_macro"]
res = cross_validate(build_pipeline(), X, y, cv=cv, groups=groups, scoring=scoring)
for m in scoring:
    v = res[f"test_{m}"]
    print(f"    {m:16s}: {v.mean() * 100:.2f}% (± {v.std() * 100:.2f}%)")

# 4. Chia 80/20 độc lập, huấn luyện mô hình cuối. TF-IDF chỉ fit trên tập train.
tr_idx, te_idx = next(StratifiedGroupKFold(n_splits=5, shuffle=True, random_state=42).split(X, y, groups))
X_tr, X_te, y_tr, y_te = X.iloc[tr_idx], X.iloc[te_idx], y.iloc[tr_idx], y.iloc[te_idx]
pipe = build_pipeline()
pipe.fit(X_tr, y_tr)
y_pred = pipe.predict(X_te)
print("\n[*] TẬP TEST ĐỘC LẬP:")
print(f"    Accuracy: {accuracy_score(y_te, y_pred) * 100:.2f}%  (n={len(y_te)})")
print(classification_report(y_te, y_pred, zero_division=0, digits=4))

labels = sorted(y.unique())
cm = confusion_matrix(y_te, y_pred, labels=labels)
ConfusionMatrixDisplay(cm, display_labels=labels).plot(cmap="Blues", xticks_rotation=30)
plt.tight_layout()
os.makedirs("models", exist_ok=True)
plt.savefig("models/confusion_matrix_recheck_20261113.png", dpi=200)

# 5. Lưu MỘT file duy nhất => không thể lệch số đặc trưng giữa train và dự đoán
joblib.dump(pipe, "models/pipeline_recheck_20261113.pkl")
print("[+] Đã lưu models/pipeline_recheck_20261113.pkl và models/confusion_matrix_recheck_20261113.png")