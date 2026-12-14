"""
Chạy từ thư mục gốc dự án:
    python ml/benchmark.py                        # đánh giá test_benchmark, ghi benchmark_results.csv
    python ml/benchmark.py test_benchmark_synth   # đánh giá bộ khác, ghi benchmark_results_<tên>.csv
Cần: models/pipeline.pkl, ml/slither_runner.py, và thư mục chứa các tệp .sol đặt tên NN_<nhãn>_<tên>.sol
(hoặc swc_*_fixed.sol cho bản đã vá).

Ba chế độ được tách riêng:
  - Pattern : chỉ PatternDetector
  - ML      : chỉ pipeline, S_ML = 1 - P(Safe), kết luận Vulnerable nếu S_ML >= T
  - Hybrid  : S_H = W_ML*S_ML + (1-W_ML)*S_PM, kết luận Vulnerable nếu S_H >= T;
              ca Pattern phát hiện mà Hybrid không cảnh báo, hoặc S_ML nằm gần ngưỡng, được gắn cờ "cần rà soát"

Lưu ý: mô hình có 6 lớp (thêm Unchecked_External_Call). Tệp thuộc lớp này đặt tên
H01_unchecked_external_call_<tên>.sol (có trong test_benchmark_v2). Với bộ không có tệp lớp này
(ví dụ test_benchmark_old_...), ở mức 6 lớp lớp đó có support = 0.
"""
import os
import sys
import time

import joblib
import matplotlib
import numpy as np
import pandas as pd

matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import (ConfusionMatrixDisplay, classification_report,
                             confusion_matrix, precision_recall_fscore_support)

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, HERE)
from features import KeywordCounts, strip_comments  # noqa: E402,F401  (cần để nạp pipeline)
from slither_runner import run_slither              # noqa: E402
sys.path.insert(1, ROOT)
from detector import PatternDetector                # noqa: E402
try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code

BENCH_NAME = sys.argv[1] if len(sys.argv) > 1 else "test_benchmark"
BENCH_DIR = os.path.join(ROOT, BENCH_NAME)
_BASE = os.path.basename(BENCH_NAME.rstrip("/\\"))
SUFFIX = "" if _BASE == "test_benchmark" else "_" + _BASE
PIPELINE = os.path.join(ROOT, "models", "pipeline.pkl")
OUT_CSV = os.path.join(ROOT, f"benchmark_results{SUFFIX}.csv")
OUT_PNG = os.path.join(ROOT, f"benchmark_confusion{SUFFIX}.png")   # không ghi đè models/confusion_matrix.png của train.py
LABELS = ["Access_Control", "Reentrancy", "Safe", "Timestamp", "Tx_Origin", "Unchecked_External_Call"]

# ---------------------------------------------------------------- Cấu hình Hybrid (đặt một lần, dùng cho cả báo cáo)
THRESHOLD = 0.5            # ngưỡng cảnh báo
W_ML, W_PM = 0.8, 0.2      # trọng số Hybrid chốt theo F1 cao nhất trên bộ gộp A+B (98 tệp), khảo sát bằng run_weight.py
REVIEW_LO, REVIEW_HI = 0.35, 0.65   # dải S_ML gần ngưỡng -> "cần rà soát" (đặt trước, không rút từ các ca lỗi)


# ---------------------------------------------------------------- 1. Nhãn thật (đặt theo tên tệp do bạn kiểm tra)
def get_truth(name: str) -> str:
    n = name.lower()
    if n.startswith("swc_") and "fixed" in n:
        return "Safe"  # bản đã vá
    for key, lab in [("unchecked_external_call", "Unchecked_External_Call"),   # kiểm trước: tên tệp gốc có thể chứa từ khóa lớp khác
                     ("access_control", "Access_Control"), ("reentrancy", "Reentrancy"),
                     ("timestamp", "Timestamp"), ("tx_origin", "Tx_Origin"), ("safe", "Safe")]:
        if f"_{key}_" in n:
            return lab
    raise ValueError(f"Không đoán được nhãn từ tên file: {name}")


# ---------------------------------------------------------------- 2. Chỉ số nhị phân
def binary_metrics(name, truth_vuln, pred_vuln, times):
    t, p = np.array(truth_vuln, bool), np.array(pred_vuln, bool)
    tp, fp = int((t & p).sum()), int((~t & p).sum())
    fn, tn = int((t & ~p).sum()), int((~t & ~p).sum())
    pr, rc, f1, _ = precision_recall_fscore_support(t, p, average="binary", zero_division=0)
    return {"Phương pháp": name, "Số file": len(t), "Accuracy": (tp + tn) / len(t),
            "Precision": pr, "Recall": rc, "F1": f1,
            "FPR": fp / (fp + tn) if (fp + tn) else float("nan"),
            "TP": tp, "FP": fp, "FN": fn, "TN": tn,
            "Thời gian TB (ms)": 1000 * float(np.mean(times)) if len(times) else float("nan")}


def main():
    if not os.path.isdir(BENCH_DIR):
        sys.exit(f"Không thấy thư mục {BENCH_DIR}")
    pipe = joblib.load(PIPELINE)
    classes = list(pipe.named_steps["rf"].classes_)
    safe_idx = classes.index("Safe")
    files = sorted(f for f in os.listdir(BENCH_DIR) if f.endswith(".sol"))
    print("=" * 70, f"\nBENCHMARK trên {len(files)} file trong {BENCH_DIR}\n", "=" * 70, sep="")
    rows = []
    for i, f in enumerate(files, 1):
        path = os.path.join(BENCH_DIR, f)
        with open(path, encoding="utf-8", errors="ignore") as fh:
            raw = fh.read()
        truth = get_truth(f)

        # Machine Learning: cùng cách xử lý đầu vào như app.py; chỉ gọi mô hình một lần
        ml_in = preprocess_code(raw)
        t0 = time.perf_counter()
        proba = pipe.predict_proba([ml_in])[0]
        ml_t = time.perf_counter() - t0
        ml_pred = classes[int(np.argmax(proba))]
        ml_conf = float(np.max(proba))                   # độ tin cậy của lớp được chọn
        ml_risk = float(1.0 - proba[safe_idx])           # S_ML: xác suất có lỗ hổng

        # Pattern Matching trên mã đã bỏ comment
        t0 = time.perf_counter()
        pat_vuln = len(PatternDetector.detect(strip_comments(raw))) > 0
        pat_t = time.perf_counter() - t0

        # Hybrid: cộng trọng số S_H; Pattern phát hiện nhưng S_H dưới ngưỡng -> gắn cờ rà soát
        t0 = time.perf_counter()
        hyb_score = W_ML * ml_risk + W_PM * float(pat_vuln)
        hyb_vuln = hyb_score >= THRESHOLD
        hyb_review = (bool(pat_vuln) and not hyb_vuln) or (REVIEW_LO <= ml_risk <= REVIEW_HI)
        hyb_t = (time.perf_counter() - t0) + ml_t + pat_t   # tổng chi phí hai thành phần + phần cộng điểm

        # Slither: copy sang thư mục ASCII, chọn solc theo pragma, đọc JSON (xem slither_runner.py)
        t0 = time.perf_counter()
        sl = run_slither(path)
        sl_t = time.perf_counter() - t0
        sl_ok = sl["status"] == "ok"

        rows.append(dict(file=f, truth=truth, ml_pred=ml_pred, ml_conf=round(ml_conf, 4),
                         ml_risk=round(ml_risk, 4), ml_time=ml_t,
                         pattern_vuln=pat_vuln, pattern_time=pat_t,
                         hybrid_score=round(hyb_score, 4), hybrid_vuln=bool(hyb_vuln),
                         hybrid_review=bool(hyb_review), hybrid_time=hyb_t,
                         slither_status="ok" if sl_ok else "error",
                         slither_vuln=sl["flagged"] if sl_ok else None,
                         slither_time=sl_t, slither_note=(sl["error"] or "").replace("\n", " ")[:300]))
        print(f"[{i}/{len(files)}] {f[:48]:48s} truth={truth:14s} ML={ml_pred:14s} "
              f"Pattern={'Vuln' if pat_vuln else 'Safe':4s} Hybrid={'Vuln' if hyb_vuln else 'Safe':4s} "
              f"Slither={'ok' if sl_ok else 'error'}")

    df = pd.DataFrame(rows)
    df.to_csv(OUT_CSV, index=False, encoding="utf-8-sig")

    truth_v = df.truth != "Safe"
    ml_v = df.ml_risk >= THRESHOLD
    pd.set_option("display.width", 250)
    hyb_name = f"Hybrid {round(W_ML*100)}/{round(W_PM*100)}"

    # ---- Bảng 1: ba chế độ tách riêng
    table = [binary_metrics("Pattern", truth_v, df.pattern_vuln, df.pattern_time),
             binary_metrics("ML (1-P(Safe)>=T)", truth_v, ml_v, df.ml_time),
             binary_metrics(hyb_name, truth_v, df.hybrid_vuln, df.hybrid_time)]
    print(f"\n=== MỨC NHỊ PHÂN, ngưỡng {THRESHOLD} ({int(truth_v.sum())} Vuln / {int((~truth_v).sum())} Safe) ===")
    print(pd.DataFrame(table).round(4).to_string(index=False))

    # ---- Bảng 2: Recall theo lớp
    vdf = df[truth_v]
    per_class = pd.DataFrame({
        "Pattern": vdf.groupby("truth").pattern_vuln.mean(),
        "ML": (vdf.ml_risk >= THRESHOLD).groupby(vdf.truth).mean(),
        "Hybrid": vdf.groupby("truth").hybrid_vuln.mean(),
        "Số file": vdf.groupby("truth").size()}).round(3)
    print("\n=== RECALL THEO LỚP ===")
    print(per_class.to_string())

    # ---- Bất đồng Pattern/ML và cờ rà soát
    pm = df.pattern_vuln.astype(bool)
    dis = pm != ml_v
    print(f"\n=== BẤT ĐỒNG PATTERN/ML: {int(dis.sum())}/{len(df)} = {dis.mean():.1%} ===")
    print(pd.crosstab([pm.rename("Pattern"), ml_v.rename("ML")], truth_v.rename("Thật sự Vuln")))
    ml_wrong = ml_v != truth_v
    flagged = ml_wrong & df.hybrid_review
    print(f"\nML đoán sai (nhị phân): {int(ml_wrong.sum())} | được gắn cờ rà soát: {int(flagged.sum())} "
          f"({flagged.sum() / max(int(ml_wrong.sum()), 1):.1%}) | hàng đợi rà soát: "
          f"{int(df.hybrid_review.sum())}/{len(df)} file ({df.hybrid_review.mean():.1%})")

    # ---- Slither: cùng tập file chạy được, so cả ba chế độ
    ok = df[df.slither_status == "ok"]
    print(f"\nSlither phân tích được {len(ok)}/{len(df)} file.")
    if len(ok):
        okv = ok.truth != "Safe"
        t_sl = [binary_metrics(f"Slither ({len(ok)} file)", okv, ok.slither_vuln.astype(bool), ok.slither_time),
                binary_metrics(f"Pattern (cùng {len(ok)} file)", okv, ok.pattern_vuln, ok.pattern_time),
                binary_metrics(f"ML (cùng {len(ok)} file)", okv, ok.ml_risk >= THRESHOLD, ok.ml_time),
                binary_metrics(f"{hyb_name} (cùng {len(ok)} file)", okv, ok.hybrid_vuln, ok.hybrid_time)]
        print("\n=== SO SÁNH VỚI SLITHER TRÊN CÙNG TẬP FILE ===")
        print(pd.DataFrame(t_sl).round(4).to_string(index=False))
    if len(ok) < len(df):
        print("Lý do Slither không chạy được:")
        print(df[df.slither_status != "ok"].slither_note.str[:110].value_counts().to_string())

    # ---- Mức 6 lớp (chỉ thành phần ML); bộ nào không có tệp Unchecked_External_Call thì lớp đó support = 0
    print("\n=== MỨC 6 LỚP (chỉ ML) ===")
    print(classification_report(df.truth, df.ml_pred, labels=LABELS, zero_division=0, digits=4))
    cm = confusion_matrix(df.truth, df.ml_pred, labels=LABELS)
    ConfusionMatrixDisplay(cm, display_labels=LABELS).plot(cmap="Blues", xticks_rotation=30)
    plt.tight_layout()
    plt.savefig(OUT_PNG, dpi=200)
    plt.close()

    wrong = df[df.truth != df.ml_pred]
    print("\n=== CÁC FILE ML ĐOÁN SAI (6 lớp) ===")
    print(wrong[["file", "truth", "ml_pred", "ml_conf", "ml_risk"]].to_string(index=False) if len(wrong) else "Không có")
    print(f"\n[+] Đã lưu {os.path.basename(OUT_CSV)} và {os.path.basename(OUT_PNG)}")


if __name__ == "__main__":
    main()