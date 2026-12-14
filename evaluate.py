"""Đánh giá Pattern Matching / ML / Hybrid trên tập test có nhãn thật.
Cấu trúc:  test_benchmark/NN_<nhãn>_*.sol   (nhãn thật nằm trong tên tệp, ví dụ 06_reentrancy_x.sol)
Chạy:        python evaluate.py    ->  results/benchmark.json + results/predictions.csv
"""
import os
import re
import sys
import json
import webbrowser
import pandas as pd
from sklearn.metrics import (accuracy_score, precision_recall_fscore_support,
                             confusion_matrix, classification_report)
from app import analyze_code, normalize_label
from ml.preprocess import preprocess_code

TEST_DIR = sys.argv[1] if len(sys.argv) > 1 else "test_benchmark"   # tập khác: python evaluate.py test_benchmark_synth
TAG = "" if os.path.basename(TEST_DIR.rstrip("/\\")) == "test_benchmark" else "_" + os.path.basename(TEST_DIR.rstrip("/\\"))
LABEL = {"safe": "Safe", "reentrancy": "Reentrancy", "access_control": "Access_Control",
         "timestamp": "Timestamp", "tx_origin": "Tx_Origin"}

rows = []
for name in sorted(os.listdir(TEST_DIR)):
    m = re.match(r"^\d+_(safe|reentrancy|access_control|timestamp|tx_origin)_", name.lower())
    if not name.endswith(".sol") or not m:
        continue
    label = LABEL[m.group(1)]                 # nhãn thật ghi trong tên tệp: 01_safe_..., 06_reentrancy_...
    with open(os.path.join(TEST_DIR, name), encoding="utf-8", errors="ignore") as f:
        code = f.read()
    
    # Phân tích qua Hybrid Engine
    r = analyze_code(code)
    
    ml_pred = normalize_label(r["ml_label"])
    pm_findings = r.get("pattern_findings", [])
    
    # LOGIC CHUẨN CHO HYBRID (Anti-False Negative):
    # Chỉ dùng kết quả Pattern để "vớt" lỗi khi ML đoán là Safe nhưng thực tế có phát hiện lỗi
    if ml_pred.lower() == "safe" and pm_findings:
        hybrid_pred = normalize_label(pm_findings[0].get("type", ml_pred))
    else:
        hybrid_pred = ml_pred

    rows.append({
        "file": name, 
        "true": label,
        "pattern": r["pm_label"], 
        "ml": ml_pred, 
        "hybrid": hybrid_pred
    })

if not rows:
    raise SystemExit(f"Không có tệp nào khớp mẫu tên NN_<nhãn>_*.sol trong {TEST_DIR}/")

df = pd.DataFrame(rows)
ui, detail = {"total": len(df)}, {}

# Định nghĩa danh sách các lớp chuẩn để tính toán chính xác
classes = ["Safe", "Reentrancy", "Access_Control", "Timestamp", "Tx_Origin"]

for m in ("pattern", "ml", "hybrid"):
    y_true = df["true"]
    y_pred = df[m]
    
    p, r_val, f, _ = precision_recall_fscore_support(y_true, y_pred, labels=classes,
                                                     average="macro", zero_division=0)
    acc = accuracy_score(y_true, y_pred)
    
    ui[m] = [round(acc * 100, 2),
             round(p * 100, 2), round(r_val * 100, 2), round(f * 100, 2)]
             
    detail[m] = {
        "report": classification_report(y_true, y_pred, labels=classes, output_dict=True, zero_division=0),
        "confusion": {
            "labels": classes,
            "matrix": confusion_matrix(y_true, y_pred, labels=classes).tolist()
        }
    }

os.makedirs("results", exist_ok=True)
with open(f"results/benchmark{TAG}.json", "w", encoding="utf-8") as f:
    json.dump({"ui": ui, "detail": detail}, f, ensure_ascii=False, indent=2)
df.to_csv(f"results/predictions{TAG}.csv", index=False, encoding="utf-8")

print(f"\nN = {len(df)} | theo lớp: {df['true'].value_counts().to_dict()}")
for m in ("pattern", "ml", "hybrid"):
    print(f"{m:<8} Acc={ui[m][0]}  P={ui[m][1]}  R={ui[m][2]}  F1={ui[m][3]}  (macro)")

# ============================================================
# TỰ ĐỘNG MỞ TRANG SO SÁNH TRÊN TRÌNH DUYỆT WEB
# ============================================================
if __name__ == "__main__":
    url = "http://localhost:5000/comparison"
    print(f"[+] Đang mở trang so sánh tự động: {url}")
    webbrowser.open(url)