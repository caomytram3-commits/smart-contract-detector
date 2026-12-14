# makeclean.py  -- chạy từ thư mục gốc dự án
import os, re, glob, hashlib
import numpy as np
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ROOT = os.path.dirname(os.path.abspath(__file__))
# Mọi thư mục benchmark cần kiểm tra (thư mục không tồn tại sẽ bị bỏ qua)
BENCH_DIRS = [os.path.join(ROOT, d) for d in
              ("test_benchmark_old_1794230695", "test_benchmark", "test_benchmark_v2")]
DATASET = os.path.join(ROOT, "dataset", "processed", "dataset.csv")
OUT = os.path.join(ROOT, "dataset", "processed", "dataset_clean.csv")
NEAR = 0.95   # ngưỡng gần trùng (cosine TF-IDF)


def strip_comments(s):
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", str(s), flags=re.S)


def h_norm(s):
    return hashlib.md5(re.sub(r"\s+", "", strip_comments(s)).encode("utf-8", "ignore")).hexdigest()


ds = pd.read_csv(DATASET)
print("Các cột trong dataset.csv:", list(ds.columns))

text_col = "code"
label_col = "label"
print(f"Cột mã nguồn: {text_col} | cột nhãn: {label_col} | số dòng: {len(ds)}")

bench_f, bench_dir_of = [], []
for bd in BENCH_DIRS:
    fs = sorted(glob.glob(os.path.join(bd, "**", "*.sol"), recursive=True))
    print(f"  {os.path.basename(bd)}: {len(fs)} file" if fs else f"  {os.path.basename(bd)}: không có / bỏ qua")
    bench_f += fs
    bench_dir_of += [os.path.basename(bd)] * len(fs)
if not bench_f:
    raise SystemExit("Không thấy file .sol trong các thư mục benchmark")
bench_s = [open(p, encoding="utf-8", errors="ignore").read() for p in bench_f]
print(f"Benchmark: {len(bench_f)} file (tính cả tệp trùng giữa các bộ)")

# dataset.csv lưu mã ĐÃ qua preprocess_code (xem build_dataset.py), nên benchmark phải qua cùng bước này
# rồi mới so sánh. Nếu so mã đã xử lý với mã thô thì bỏ sót cả những tệp trùng hệt.
import sys
sys.path.insert(0, ROOT)
sys.path.insert(1, os.path.join(ROOT, "ml"))
try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code
bench_s = [preprocess_code(s) for s in bench_s]

train_s = ds[text_col].astype(str).tolist()
bench_hash = {h_norm(s) for s in bench_s}
by_hash = np.array([h_norm(x) in bench_hash for x in train_s])

vec = TfidfVectorizer(token_pattern=r"[A-Za-z_]\w+", ngram_range=(1, 2), lowercase=False)
vec.fit([strip_comments(x) for x in train_s + bench_s])
sim = cosine_similarity(vec.transform([strip_comments(x) for x in train_s]),
                        vec.transform([strip_comments(x) for x in bench_s]))
by_sim = sim.max(axis=1) >= NEAR
drop = by_hash | by_sim
print(f"[kiểm tra] cosine lớn nhất = {sim.max():.3f} | trung bình = {sim.max(axis=1).mean():.3f}")

# Cosine lớn nhất theo từng thư mục benchmark (để biết bộ nào gần dữ liệu train nhất)
dirs = np.array(bench_dir_of)
for name in dict.fromkeys(bench_dir_of):
    m = sim[:, dirs == name].max()
    print(f"    {name}: cosine lớn nhất với dữ liệu train = {m:.3f}")

ii, jj = np.where(sim >= 0.90)
for i, j in zip(ii, jj):
    print(f"  cặp >= 0.90: train[{ds['file'].iloc[i]} | {ds[label_col].iloc[i]}] ~ "
          f"benchmark[{os.path.relpath(bench_f[j], ROOT)}] cosine={sim[i, j]:.3f}")

print("\n=== KẾT QUẢ ===")
print(f"Trùng (băm chuẩn hóa):          {int(by_hash.sum())}")
print(f"Gần trùng (cosine >= {NEAR}):     {int(by_sim.sum())}")
for t in (0.90, 0.98):
    print(f"  (tham khảo) cosine >= {t}:      {int((sim.max(axis=1) >= t).sum())}")
print(f"loại tổng: {int(drop.sum())}/{len(ds)}")

print("\nSố dòng bị loại theo lớp:")
print(ds[drop][label_col].value_counts().to_string() if drop.any() else "(không có)")
print("\nSố dòng còn lại theo lớp:")
print(ds[~drop][label_col].value_counts().to_string())

if drop.any() and "file" in ds.columns:
    print("\nTên file bị loại:")
    print(ds[drop]["file"].tolist())

ds[~drop].to_csv(OUT, index=False, encoding="utf-8-sig")
print(f"\n[+] Đã lưu {OUT}")