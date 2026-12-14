
import glob
import os
import sys

import numpy as np
import pandas as pd

from scipy.sparse import csr_matrix
from scipy.sparse.csgraph import connected_components

from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity
from sklearn.model_selection import (
    StratifiedGroupKFold,
    StratifiedKFold,
    cross_validate,
    train_test_split,
)
from sklearn.pipeline import FeatureUnion, Pipeline

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from features import KeywordCounts, normalize, strip_comments  # noqa: E402

try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code


# ============================================================
# 1. CONFIGURATION
# ============================================================

DATASET = os.path.join("dataset", "processed", "dataset_clean.csv")

ALL_DIRS = [
    "test_benchmark_old_1794230695",
    "test_benchmark",
    "test_benchmark_v2",
]

EVAL = {
    "A": "test_benchmark_old_1794230695",
    "v2": "test_benchmark_v2",
}

SEEDS = [42, 7, 13, 21, 99]

SIMILARITY_LOW = 0.90
SIMILARITY_HIGH = 0.95

REPORT_DIR = "results"
REPORT_FILE = os.path.join(
    REPORT_DIR, "train_benchmark_similarity.csv"
)


# ============================================================
# 2. MODEL PIPELINE
# ============================================================

def build_pipeline():
    # Giữ nguyên pipeline trong train.py
    feats = FeatureUnion([
        (
            "tfidf",
            TfidfVectorizer(
                preprocessor=normalize,
                max_features=5000,
                ngram_range=(1, 2),
            ),
        ),
        ("kw", KeywordCounts()),
    ])

    rf = RandomForestClassifier(
        n_estimators=200,
        random_state=42,
        n_jobs=-1,
    )

    return Pipeline([
        ("features", feats),
        ("rf", rf),
    ])


def new_vectorizer():
    return TfidfVectorizer(
        token_pattern=r"[A-Za-z_]\w+",
        ngram_range=(1, 2),
        lowercase=False,
    )


def clean_for_similarity(code):
    return strip_comments(str(code))


# ============================================================
# 3. READ DATA
# ============================================================

def read_dir_records(directory):
    """
    Đọc benchmark, giữ lại đường dẫn và tên bộ dữ liệu.
    Không ghi đè các file chỉ vì trùng basename.
    """
    paths = sorted(
        glob.glob(
            os.path.join(directory, "**", "*.sol"),
            recursive=True,
        )
    )

    records = []

    for path in paths:
        with open(
            path,
            encoding="utf-8",
            errors="ignore",
        ) as fh:
            code = preprocess_code(fh.read())

        records.append({
            "dataset": directory,
            "filename": os.path.basename(path),
            "path": os.path.relpath(path),
            "code": code,
        })

    return records


def read_dir(directory):
    """
    Giữ cách tra cứu theo basename để tương thích
    với benchmark_results hiện tại.
    """
    records = read_dir_records(directory)
    return {
        item["filename"]: item["code"]
        for item in records
    }


# ============================================================
# 4. LOAD TRAINING DATA
# ============================================================

if not os.path.isfile(DATASET):
    raise FileNotFoundError(
        f"Khong tim thay dataset: {DATASET}"
    )

df = pd.read_csv(DATASET)

if "code" not in df.columns or "label" not in df.columns:
    raise ValueError(
        "Dataset phai co hai cot code va label."
    )

X = df["code"].fillna("").astype(str).reset_index(drop=True)
y = df["label"].astype(str).to_numpy()

print("=" * 70)
print("TRAINING DATA AUDIT")
print("=" * 70)

print(f"[*] So mau huan luyen: {len(df)}")
print("[*] Phan bo nhan:")
print(df["label"].value_counts().to_string())


# ============================================================
# 5. NEAR-DUPLICATE INSIDE TRAINING DATA
# ============================================================

print("\n=== 1. GAN TRUNG BEN TRONG TAP TRAIN ===")

vec = new_vectorizer()

train_clean = [
    clean_for_similarity(code)
    for code in X
]

S = cosine_similarity(
    vec.fit_transform(train_clean)
)

np.fill_diagonal(S, 0)

nn = S.max(axis=1)

for threshold in (0.98, 0.95, 0.90):
    count = int((nn >= threshold).sum())

    print(
        f"  Mau co hang xom cosine >= {threshold}: "
        f"{count}/{len(df)}"
    )

groups = {}

for threshold in (0.95, 0.90):
    n, g = connected_components(
        csr_matrix(S >= threshold),
        directed=False,
    )

    sizes = np.bincount(g)

    multi = np.where(sizes > 1)[0]

    mixed = sum(
        len(set(y[g == group_id])) > 1
        for group_id in multi
    )

    groups[threshold] = g

    print(
        f"  Nguong {threshold}: {n} nhom | "
        f"{len(multi)} nhom co >1 mau "
        f"(lon nhat {sizes.max()})"
    )

    print(
        f"      {int(sizes[multi].sum())} mau nam trong "
        f"nhom gan trung | {mixed} nhom lan nhieu nhan"
    )


# ============================================================
# 6. CROSS VALIDATION
# ============================================================

print("\n=== 2. CROSS VALIDATION (5 SEED x 5 FOLD) ===")

scoring = ["accuracy", "f1_macro"]


def run_cv(name, make_cv, grp=None):
    acc = []
    f1 = []

    for seed in SEEDS:
        result = cross_validate(
            build_pipeline(),
            X,
            y,
            cv=make_cv(seed),
            groups=grp,
            scoring=scoring,
        )

        acc.extend(result["test_accuracy"])
        f1.extend(result["test_f1_macro"])

    print(
        f"  {name:32s} "
        f"acc {np.mean(acc) * 100:5.2f}% "
        f"(+-{np.std(acc) * 100:4.2f}) | "
        f"f1_macro {np.mean(f1) * 100:5.2f}% "
        f"(+-{np.std(f1) * 100:4.2f})"
    )


run_cv(
    "StratifiedKFold (nhu train.py)",
    lambda seed: StratifiedKFold(
        5,
        shuffle=True,
        random_state=seed,
    ),
)

for threshold in (0.95, 0.90):
    run_cv(
        f"GroupKFold nhom cosine {threshold}",
        lambda seed: StratifiedGroupKFold(
            5,
            shuffle=True,
            random_state=seed,
        ),
        groups[threshold],
    )


# ============================================================
# 7. READ ALL BENCHMARK FILES
# ============================================================

print("\n=== 3. DO TUONG DONG TRAIN - BENCHMARK ===")

benchmark_records = []

for directory in ALL_DIRS:
    if not os.path.isdir(directory):
        print(f"[!] Bo qua {directory}: khong ton tai")
        continue

    records = read_dir_records(directory)

    benchmark_records.extend(records)

    print(
        f"  {directory}: {len(records)} file"
    )

if not benchmark_records:
    raise RuntimeError(
        "Khong tim thay file Solidity trong cac thu muc benchmark."
    )

benchmark_clean = [
    clean_for_similarity(item["code"])
    for item in benchmark_records
]

# Fit vectorizer trên tập train + benchmark
# để tính cosine trên cùng không gian đặc trưng.
vb = new_vectorizer()

vb.fit(train_clean + benchmark_clean)

train_matrix = vb.transform(train_clean)
benchmark_matrix = vb.transform(benchmark_clean)

similarity_matrix = cosine_similarity(
    train_matrix,
    benchmark_matrix,
)

# Mỗi mẫu train lấy benchmark gần giống nhất.
best_indices = similarity_matrix.argmax(axis=1)

mx = similarity_matrix[
    np.arange(len(X)),
    best_indices,
]

n90 = int((mx >= SIMILARITY_LOW).sum())
n95 = int((mx >= SIMILARITY_HIGH).sum())

print("\n  Ket qua:")
print(f"    Benchmark file: {len(benchmark_records)}")
print(f"    Train mau: {len(X)}")
print(f"    Cosine >= 0.90: {n90}")
print(f"    Cosine >= 0.95: {n95}")


# ============================================================
# 8. EXPORT TRAIN - BENCHMARK SIMILARITY REPORT
# ============================================================

report_rows = []

for train_index, benchmark_index in enumerate(best_indices):
    similarity = float(mx[train_index])

    benchmark = benchmark_records[int(benchmark_index)]

    if similarity >= SIMILARITY_HIGH:
        warning = "GAN_TRUNG_RAT_CAO"

    elif similarity >= SIMILARITY_LOW:
        warning = "GAN_TRUNG_CAO"

    else:
        warning = "DUOI_NGUONG_CANH_BAO"

    report_rows.append({
        "Train_Index": train_index,
        "Train_Label": y[train_index],
        "Benchmark_Dataset": benchmark["dataset"],
        "Benchmark_File": benchmark["filename"],
        "Benchmark_Path": benchmark["path"],
        "Cosine_Similarity": round(similarity, 6),
        "Warning": warning,
    })

report_df = pd.DataFrame(report_rows)

report_df = report_df.sort_values(
    "Cosine_Similarity",
    ascending=False,
).reset_index(drop=True)

os.makedirs(REPORT_DIR, exist_ok=True)

report_df.to_csv(
    REPORT_FILE,
    index=False,
    encoding="utf-8-sig",
)

print("\n  Bao cao da xuat:")
print(f"    {REPORT_FILE}")

print("\n  Phan loai:")
print(
    report_df["Warning"]
    .value_counts()
    .to_string()
)

print("\n  Top 10 mau train gan benchmark nhat:")

print(
    report_df.head(10)[[
        "Train_Index",
        "Train_Label",
        "Benchmark_Dataset",
        "Benchmark_File",
        "Cosine_Similarity",
        "Warning",
    ]].to_string(index=False)
)


# ============================================================
# 9. LOAD BENCHMARK RESULTS FOR SENSITIVITY ANALYSIS
# ============================================================

print("\n=== 4. DO NHAY KHI LOAI MAU GAN TRUNG ===")

data = {}

for name, directory in EVAL.items():
    result_file = os.path.join(
        "benchmark_results_" + directory + ".csv"
    )

    if not os.path.isfile(result_file):
        raise FileNotFoundError(
            f"Khong tim thay benchmark result: {result_file}"
        )

    res = pd.read_csv(result_file)

    cols = {
        column.lower(): column
        for column in res.columns
    }

    if "file" not in cols or "truth" not in cols:
        raise SystemExit(
            f"CSV {directory} thieu cot file/truth: "
            f"{list(res.columns)}"
        )

    codes = read_dir(directory)

    keep = []

    for filename, truth in zip(
        res[cols["file"]],
        res[cols["truth"]],
    ):
        filename = os.path.basename(str(filename))

        if filename in codes:
            keep.append((codes[filename], truth))

    data[name] = (
        pd.Series([code for code, _ in keep]),
        np.array([truth for _, truth in keep]),
    )

    print(
        f"  Bo {name}: {len(keep)}/{len(res)} tep khop ten"
    )


# ============================================================
# 10. TRAINING SENSITIVITY ANALYSIS
# ============================================================

rows = []

conditions = (
    ("hien tai", np.ones(len(df), dtype=bool)),
    ("bo cosine>=0.90", mx < SIMILARITY_LOW),
)

for condition, keep_mask in conditions:
    Xk = X[keep_mask].reset_index(drop=True)
    yk = y[keep_mask]

    print(
        f"\n  Dieu kien: {condition} "
        f"| con {len(Xk)}/{len(X)} mau train"
    )

    for seed in SEEDS:
        X_tr, _, y_tr, _ = train_test_split(
            Xk,
            yk,
            test_size=0.2,
            random_state=seed,
            stratify=yk,
        )

        pipe = build_pipeline().fit(X_tr, y_tr)

        safe_i = list(pipe.classes_).index("Safe")

        for name, (codes, truth) in data.items():
            risk = (
                1 - pipe.predict_proba(codes)[:, safe_i]
            )

            prediction = pipe.predict(codes)

            vp = risk >= 0.5
            vt = truth != "Safe"

            rows.append({
                "dieu_kien": condition,
                "bo": name,
                "seed": seed,
                "acc_6lop": (
                    prediction == truth
                ).mean(),
                "acc_nhi_phan": (
                    vp == vt
                ).mean(),
                "FP": int((vp & ~vt).sum()),
                "FN": int((~vp & vt).sum()),
            })


# ============================================================
# 11. PRINT FINAL RESULTS
# ============================================================

R = pd.DataFrame(rows)

print("\n=== 5. KET QUA TAI LAP SEED 42 ===")

base = R[
    (R["seed"] == 42)
    & (R["dieu_kien"] == "hien tai")
]

print(
    base.round(4).to_string(index=False)
)

print("\n=== 6. TRUNG BINH 5 SEED CHIA TRAIN/TEST ===")

summary = R.groupby(
    ["bo", "dieu_kien"]
)[
    ["acc_6lop", "acc_nhi_phan", "FP", "FN"]
].mean()

print(summary.round(4).to_string())

print("\n" + "=" * 70)
print("AUDIT HOAN TAT")
print("=" * 70)

print(f"Train samples: {len(df)}")
print(f"Benchmark files: {len(benchmark_records)}")
print(f"Near-duplicate >= 0.90: {n90}")
print(f"Near-duplicate >= 0.95: {n95}")
print(f"Similarity report: {REPORT_FILE}")

