"""
Chạy từ thư mục gốc dự án:  python make_bench_v2.py

Tạo thư mục test_benchmark_v2 gồm:
  - các tệp của test_benchmark KHÔNG trùng nội dung với bộ 56 tệp (test_benchmark_old_1794230695)
  - N_HOLDOUT tệp Unchecked_External_Call bốc ngẫu nhiên (seed cố định) từ dataset/raw,
    đặt tên H01_unchecked_external_call_<tên>.sol
Sau đó: chuyển 8 tệp đó ra khỏi dataset/raw, và xóa chúng khỏi dataset/processed/dataset.csv (có sao lưu).
Bộ 56 tệp cũ không bị đụng tới.
"""
import glob
import hashlib
import os
import random
import re
import shutil
import sys

import pandas as pd

sys.path.insert(0, "ml")
from features import strip_comments  # noqa: E402

A_DIR = "test_benchmark_old_1794230695"
B_SRC = "test_benchmark"
B_DIR = "test_benchmark_v2"
RAW_NEW = os.path.join("dataset", "raw", "unchecked_external_call")
HOLDOUT_DIR = os.path.join("dataset", "holdout_unchecked_external_call")
DATASET = os.path.join("dataset", "processed", "dataset.csv")
DATASET_BACKUP = os.path.join("dataset", "processed", "dataset_before_holdout.csv")
N_HOLDOUT = 8
SEED = 42
KEYS = ["access_control", "reentrancy", "timestamp", "tx_origin", "safe", "unchecked_external_call"]


def norm_hash(path):
    with open(path, encoding="utf-8", errors="ignore") as fh:
        s = re.sub(r"\s+", "", strip_comments(fh.read()))
    return hashlib.md5(s.encode("utf-8", errors="ignore")).hexdigest()


def label_ok(name):
    n = name.lower()
    return (n.startswith("swc_") and "fixed" in n) or any(f"_{k}_" in n for k in KEYS)


if os.path.exists(B_DIR):
    sys.exit(f"{B_DIR} đã tồn tại. Xóa hoặc đổi tên trước khi chạy lại.")
if not os.path.isdir(RAW_NEW):
    sys.exit(f"Không thấy {RAW_NEW} (có thể 8 tệp đã được tách từ lần chạy trước).")

a_hashes = {norm_hash(p) for p in glob.glob(os.path.join(A_DIR, "*.sol"))}
os.makedirs(B_DIR)

# 1. Bộ test_benchmark, bỏ tệp trùng với bộ 56
copied, skipped, used = 0, [], set()
for p in sorted(glob.glob(os.path.join(B_SRC, "**", "*.sol"), recursive=True)):
    name = os.path.basename(p)
    if norm_hash(p) in a_hashes:
        skipped.append(name)
        continue
    if name in used:
        name = f"dup{copied}_{name}"
    used.add(name)
    shutil.copy(p, os.path.join(B_DIR, name))
    copied += 1
print(f"[*] Từ {B_SRC}: chép {copied} tệp, bỏ {len(skipped)} tệp trùng với bộ 56: {skipped}")

# 2. Bốc tệp lớp mới
cands = sorted(f for f in os.listdir(RAW_NEW) if f.endswith(".sol"))
pick = random.Random(SEED).sample(cands, N_HOLDOUT)
os.makedirs(HOLDOUT_DIR, exist_ok=True)
for i, f in enumerate(pick, 1):
    shutil.copy(os.path.join(RAW_NEW, f), os.path.join(B_DIR, f"H{i:02d}_unchecked_external_call_{f}"))
    shutil.move(os.path.join(RAW_NEW, f), os.path.join(HOLDOUT_DIR, f))
print(f"[*] Tách {len(pick)} tệp Unchecked_External_Call sang {B_DIR} và {HOLDOUT_DIR}")

# 3. Bỏ khỏi dataset.csv (có sao lưu)
d = pd.read_csv(DATASET)
shutil.copy(DATASET, DATASET_BACKUP)
n0 = len(d)
d = d[~((d.label == "Unchecked_External_Call") & d.file.isin(pick))]
d.to_csv(DATASET, index=False, encoding="utf-8")
print(f"[*] dataset.csv: {n0} -> {len(d)} mẫu (sao lưu: {DATASET_BACKUP})")
print(d.label.value_counts().to_string())

# 4. Kiểm tra tên tệp có đoán được nhãn không
bad = [f for f in os.listdir(B_DIR) if f.endswith(".sol") and not label_ok(f)]
print(f"\n[*] {B_DIR}: tổng {len(os.listdir(B_DIR))} tệp")
if bad:
    print(f"[!] {len(bad)} tệp có tên không chứa nhãn dạng _<nhãn>_ nên get_truth sẽ lỗi, cần đổi tên:")
    for f in bad:
        print("    ", f)
else:
    print("[+] Mọi tên tệp đều đoán được nhãn.")