"""Tách hold-out: chuyển ~30% hợp đồng THẬT (không phải gen_*) của mỗi lớp
từ dataset/raw sang test_benchmark, để mô hình KHÔNG được học chúng.

Chạy MỘT lần:  python split_holdout.py
Sau đó: tạo lại dataset.csv (script build dataset) và huấn luyện lại (python ml/train.py).
"""
import os
import random
import shutil
import time

RAW = "dataset/raw"
TEST = "test_benchmark"
BACKUP = "dataset_raw_backup"      # sao lưu ngoài thư mục dataset/ để trang /dataset không liệt kê trùng
FRACTION = 0.3
random.seed(42)

if not os.path.exists(BACKUP):
    shutil.copytree(RAW, BACKUP)
if os.path.exists(TEST):
    shutil.move(TEST, f"{TEST}_old_{int(time.time())}")   # tập test cũ (trùng train), không dùng nữa
os.makedirs(TEST)

n = 0
print(f"{'lớp':<16}{'thật':>6}{'gen_':>6}{'chuyển sang test':>20}")
for folder in sorted(os.listdir(RAW)):
    path = os.path.join(RAW, folder)
    if not os.path.isdir(path):
        continue
    files = [f for f in sorted(os.listdir(path)) if f.endswith(".sol")]
    real = [f for f in files if not f.lower().startswith("gen_")]
    k = round(len(real) * FRACTION) if len(real) >= 2 else 0
    for name in random.sample(real, k):
        n += 1
        shutil.move(os.path.join(path, name), os.path.join(TEST, f"{n:02d}_{folder}_{name}"))
    note = "  <-- ít mẫu, cần bổ sung hợp đồng thật" if k < 5 else ""
    print(f"{folder:<16}{len(real):>6}{len(files) - len(real):>6}{k:>20}{note}")
print(f"\nĐã chuyển {n} tệp vào {TEST}/. Bản sao lưu: {BACKUP}/")