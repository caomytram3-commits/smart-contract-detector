# dedupe_check.py  -- chạy từ thư mục gốc dự án
#   python dedupe_check.py test_benchmark
#   python dedupe_check.py test_benchmark_old
import os, sys, glob, re, hashlib
import pandas as pd
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics.pairwise import cosine_similarity

ROOT = os.path.dirname(os.path.abspath(__file__))
BENCH_NAME = sys.argv[1] if len(sys.argv) > 1 else "test_benchmark"
BENCH_DIR = os.path.join(ROOT, BENCH_NAME)

# Các thư mục dùng để HUẤN LUYỆN. Kiểm tra lại trong ml\train.py xem train đọc thư mục nào.
TRAIN_DIRS = [os.path.join(ROOT, "dataset", "raw"),
              os.path.join(ROOT, "smartbugs-curated"),
              os.path.join(ROOT, "uploads")]
NEAR = 0.95   # ngưỡng gần trùng (cosine TF-IDF)


def list_sol(dirs):
    out = []
    for d in dirs:
        if os.path.isdir(d):
            out += glob.glob(os.path.join(d, "**", "*.sol"), recursive=True)
        else:
            print(f"[!] Không thấy thư mục: {d}")
    return sorted(set(out))


def read(p):
    with open(p, encoding="utf-8", errors="ignore") as f:
        return f.read()


def strip_comments(s):
    return re.sub(r"//.*|/\*.*?\*/", "", s, flags=re.S)


def h_raw(s):  return hashlib.md5(s.encode("utf-8", "ignore")).hexdigest()
def h_norm(s): return hashlib.md5(re.sub(r"\s+", "", strip_comments(s)).encode("utf-8", "ignore")).hexdigest()


train_f = list_sol(TRAIN_DIRS)
bench_f = list_sol([BENCH_DIR])
if not bench_f:
    sys.exit(f"Không thấy file .sol trong {BENCH_DIR}")
train_s = [read(p) for p in train_f]
bench_s = [read(p) for p in bench_f]
print(f"Train: {len(train_f)} file | Benchmark ({BENCH_NAME}): {len(bench_f)} file")

raw_set, norm_set = {h_raw(s) for s in train_s}, {h_norm(s) for s in train_s}

vec = TfidfVectorizer(token_pattern=r"[A-Za-z_]\w+", ngram_range=(1, 2), lowercase=False)
vec.fit([strip_comments(s) for s in train_s + bench_s])
sim = cosine_similarity(vec.transform([strip_comments(s) for s in bench_s]),
                        vec.transform([strip_comments(s) for s in train_s]))

rows = []
for i, (p, s) in enumerate(zip(bench_f, bench_s)):
    j = int(sim[i].argmax())
    rows.append(dict(bench=os.path.basename(p),
                     exact=h_raw(s) in raw_set,
                     normalized=h_norm(s) in norm_set,
                     max_sim=round(float(sim[i, j]), 3),
                     closest_train=os.path.relpath(train_f[j], ROOT)))
df = pd.DataFrame(rows)
df["near_dup"] = df.max_sim >= NEAR
df["any_dup"] = df.exact | df.normalized | df.near_dup

print("\n=== TỔNG KẾT ===")
print(f"Trùng y hệt:                 {int(df.exact.sum())}/{len(df)}")
print(f"Trùng sau chuẩn hóa:         {int(df.normalized.sum())}/{len(df)}")
print(f"Gần trùng (cosine >= {NEAR}): {int(df.near_dup.sum())}/{len(df)}")
for t in (0.90, 0.98):
    print(f"  (tham khảo) cosine >= {t}: {int((df.max_sim >= t).sum())}")
print(f"Tổng file bị trùng (bất kỳ tiêu chí): {int(df.any_dup.sum())}/{len(df)}")

if df.any_dup.any():
    pd.set_option("display.width", 250)
    print("\n=== CÁC FILE BỊ TRÙNG ===")
    print(df[df.any_dup].to_string(index=False))

out = os.path.join(ROOT, f"dedupe_report_{os.path.basename(BENCH_NAME)}.csv")
df.to_csv(out, index=False, encoding="utf-8-sig")
print(f"\n[+] Đã lưu {os.path.basename(out)}")