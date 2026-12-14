
import os
import numpy as np
import pandas as pd
from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support
)

# ============================================================
# 1. CONFIGURATION
# ============================================================

BASE_DIR = os.path.dirname(os.path.abspath(__file__))

DEFAULT_CSV = os.path.join(
    BASE_DIR,
    "benchmark_results_test_benchmark_old_1794230695.csv"
)

OUTPUT_DIR = os.path.join(
    BASE_DIR,
    "weight_comparison_60_40_vs_70_30"
)

THRESHOLDS = [0.40, 0.45, 0.50, 0.55, 0.60]

CONFIGS = [
    (0.60, 0.40, "60/40"),
    (0.70, 0.30, "70/30")
]


# ============================================================
# 2. DATA PREPROCESSING
# ============================================================

def normalize_label(value):
    return str(value).strip().lower().replace(" ", "_")


def parse_bool(value):
    if isinstance(value, bool):
        return value

    if pd.isna(value):
        return False

    if isinstance(value, (int, float)):
        return value != 0

    return str(value).strip().lower() in (
        "true", "1", "yes", "y"
    )


def load_data(filename):

    if not os.path.isfile(filename):
        raise FileNotFoundError(
            f"Không tìm thấy file: {filename}"
        )

    df = pd.read_csv(filename)

    required = ["truth", "ml_pred", "pattern_vuln"]

    missing = [
        col for col in required
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"CSV thiếu các cột: {missing}"
        )

    if "ml_conf" not in df.columns:
        raise ValueError(
            "CSV không có cột ml_conf. "
            "Cần bổ sung confidence thực tế từ ML."
        )

    df = df.dropna(
        subset=["truth", "ml_pred", "ml_conf"]
    ).copy()

    df["truth_norm"] = df["truth"].apply(normalize_label)
    df["ml_pred_norm"] = df["ml_pred"].apply(normalize_label)

    df["ml_conf"] = pd.to_numeric(
        df["ml_conf"], errors="coerce"
    )

    df = df.dropna(subset=["ml_conf"]).copy()

    if df.empty:
        raise ValueError("Không có dữ liệu hợp lệ.")

    # Chấp nhận confidence dạng 0-1 hoặc 0-100
    if df["ml_conf"].max() > 1:
        if df["ml_conf"].max() > 100:
            raise ValueError("ml_conf vượt quá 100.")
        df["ml_conf"] /= 100.0

    if not df["ml_conf"].between(0, 1).all():
        raise ValueError("ml_conf phải nằm trong khoảng 0-1.")

    df["pattern_vuln"] = df["pattern_vuln"].apply(parse_bool)

    # Nhãn thực tế
    df["truth_binary"] = (
        df["truth_norm"] != "safe"
    ).astype(int)

    # ML chỉ đóng góp khi dự đoán có lỗ hổng
    df["ml_score"] = np.where(
        df["ml_pred_norm"].isin(["safe", "unknown"]),
        0.0,
        df["ml_conf"]
    )

    # Pattern Matching: 1 nếu phát hiện, 0 nếu không
    df["pattern_score"] = df["pattern_vuln"].astype(float)

    # Giữ lại số dòng gốc để truy vết
    df["sample_id"] = df.index

    return df.reset_index(drop=True)


# ============================================================
# 3. CALCULATE HYBRID SCORE
# ============================================================

def calculate_score(df, w_ml, w_pat):

    return (
        w_ml * df["ml_score"].to_numpy()
        + w_pat * df["pattern_score"].to_numpy()
    )


# ============================================================
# 4. EVALUATION METRICS
# ============================================================

def evaluate_predictions(truth, predictions):

    accuracy = accuracy_score(truth, predictions)

    precision, recall, f1, _ = (
        precision_recall_fscore_support(
            truth,
            predictions,
            average="binary",
            zero_division=0
        )
    )

    tp = int(np.sum((truth == 1) & (predictions == 1)))
    fp = int(np.sum((truth == 0) & (predictions == 1)))
    fn = int(np.sum((truth == 1) & (predictions == 0)))
    tn = int(np.sum((truth == 0) & (predictions == 0)))

    return {
        "Accuracy": round(accuracy, 4),
        "Precision": round(precision, 4),
        "Recall": round(recall, 4),
        "F1-Score": round(f1, 4),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn
    }


# ============================================================
# 5. MAIN COMPARISON
# ============================================================

def main():

    print("=" * 75)
    print("SO SÁNH TRỌNG SỐ HYBRID: 60/40 VS 70/30")
    print("=" * 75)

    try:
        df = load_data(DEFAULT_CSV)
    except (FileNotFoundError, ValueError) as error:
        print(f"\n[!] {error}")
        return

    os.makedirs(OUTPUT_DIR, exist_ok=True)

    truth = df["truth_binary"].to_numpy()

    print(f"\nFile: {DEFAULT_CSV}")
    print(f"Số mẫu: {len(df)}")
    print(f"Safe: {(truth == 0).sum()}")
    print(f"Vulnerable: {(truth == 1).sum()}")
    print(f"Các ngưỡng: {THRESHOLDS}")

    # Tính điểm Hybrid cho hai cấu hình
    scores = {}

    for w_ml, w_pat, name in CONFIGS:
        scores[name] = calculate_score(
            df, w_ml, w_pat
        )

    # --------------------------------------------------------
    # A. METRICS AT EACH THRESHOLD
    # --------------------------------------------------------

    metrics_rows = []
    comparison_rows = []

    predictions_by_config = {
        "60/40": {},
        "70/30": {}
    }

    for threshold in THRESHOLDS:

        predictions = {}

        for _, _, name in CONFIGS:

            pred = (
                scores[name] >= threshold
            ).astype(int)

            predictions[name] = pred
            predictions_by_config[name][threshold] = pred

            metrics = evaluate_predictions(truth, pred)

            metrics_rows.append({
                "Cấu hình": name,
                "Ngưỡng": threshold,
                **metrics
            })

        # So sánh trực tiếp hai cấu hình
        pred_60 = predictions["60/40"]
        pred_70 = predictions["70/30"]

        changed = pred_60 != pred_70

        comparison_rows.append({
            "Ngưỡng": threshold,
            "Số mẫu khác nhau": int(changed.sum()),
            "60/40 dự đoán Vulnerable": int(pred_60.sum()),
            "70/30 dự đoán Vulnerable": int(pred_70.sum()),
            "60/40 tốt hơn về F1": (
                evaluate_predictions(truth, pred_60)["F1-Score"]
                >
                evaluate_predictions(truth, pred_70)["F1-Score"]
            ),
            "70/30 tốt hơn về F1": (
                evaluate_predictions(truth, pred_70)["F1-Score"]
                >
                evaluate_predictions(truth, pred_60)["F1-Score"]
            )
        })

    metrics_df = pd.DataFrame(metrics_rows)
    comparison_df = pd.DataFrame(comparison_rows)

    # --------------------------------------------------------
    # B. SCORE DISTRIBUTION
    # --------------------------------------------------------

    score_rows = []

    for _, _, name in CONFIGS:

        score = scores[name]

        score_rows.append({
            "Cấu hình": name,
            "Điểm Hybrid trung bình": round(
                float(np.mean(score)), 4
            ),
            "Độ lệch chuẩn điểm": round(
                float(np.std(score)), 4
            ),
            "Điểm thấp nhất": round(
                float(np.min(score)), 4
            ),
            "Điểm cao nhất": round(
                float(np.max(score)), 4
            )
        })

    score_df = pd.DataFrame(score_rows)

    # --------------------------------------------------------
    # C. STABILITY ACROSS THRESHOLDS
    # --------------------------------------------------------

    stability_rows = []

    for _, _, name in CONFIGS:

        predictions_list = [
            predictions_by_config[name][t]
            for t in THRESHOLDS
        ]

        prediction_matrix = np.column_stack(
            predictions_list
        )

        # Số mẫu có kết quả giống nhau ở cả 5 ngưỡng
        stable_samples = int(
            np.all(
                prediction_matrix ==
                prediction_matrix[:, [0]],
                axis=1
            ).sum()
        )

        # Tổng số lần dự đoán thay đổi giữa hai ngưỡng liền kề
        threshold_flips = int(
            np.sum(
                prediction_matrix[:, 1:]
                != prediction_matrix[:, :-1]
            )
        )

        stability_rows.append({
            "Cấu hình": name,
            "Mẫu ổn định cả 5 ngưỡng": stable_samples,
            "Mẫu thay đổi theo ngưỡng": (
                len(df) - stable_samples
            ),
            "Tổng số lần đổi dự đoán": threshold_flips
        })

    stability_df = pd.DataFrame(stability_rows)

    # --------------------------------------------------------
    # D. SAMPLE-LEVEL DIFFERENCES
    # --------------------------------------------------------

    sample_df = pd.DataFrame({
        "Sample_ID": df["sample_id"],
        "Truth": df["truth"],
        "ML_Pred": df["ml_pred"],
        "ML_Confidence": df["ml_conf"],
        "Pattern_Vuln": df["pattern_vuln"],
        "Hybrid_Score_60_40": scores["60/40"],
        "Hybrid_Score_70_30": scores["70/30"],
        "Score_Difference": (
            scores["70/30"] - scores["60/40"]
        )
    })

    for threshold in THRESHOLDS:

        pred_60 = predictions_by_config["60/40"][threshold]
        pred_70 = predictions_by_config["70/30"][threshold]

        sample_df[f"60_40_T{threshold}"] = pred_60
        sample_df[f"70_30_T{threshold}"] = pred_70

        sample_df[f"Different_T{threshold}"] = (
            pred_60 != pred_70
        )

    # --------------------------------------------------------
    # E. PRINT RESULTS
    # --------------------------------------------------------

    print("\n" + "=" * 75)
    print("A. KẾT QUẢ ĐÁNH GIÁ TẠI TỪNG NGƯỠNG")
    print("=" * 75)

    print(metrics_df.to_string(index=False))

    print("\n" + "=" * 75)
    print("B. SO SÁNH TRỰC TIẾP 60/40 VÀ 70/30")
    print("=" * 75)

    print(comparison_df.to_string(index=False))

    print("\n" + "=" * 75)
    print("C. PHÂN BỐ ĐIỂM HYBRID")
    print("=" * 75)

    print(score_df.to_string(index=False))

    print("\n" + "=" * 75)
    print("D. ĐỘ ỔN ĐỊNH KHI THAY ĐỔI NGƯỠNG")
    print("=" * 75)

    print(stability_df.to_string(index=False))

    # --------------------------------------------------------
    # F. EXPORT CSV
    # --------------------------------------------------------

    metrics_df.to_csv(
        os.path.join(OUTPUT_DIR, "threshold_metrics.csv"),
        index=False,
        encoding="utf-8-sig"
    )

    comparison_df.to_csv(
        os.path.join(OUTPUT_DIR, "weight_comparison.csv"),
        index=False,
        encoding="utf-8-sig"
    )

    score_df.to_csv(
        os.path.join(OUTPUT_DIR, "hybrid_score_statistics.csv"),
        index=False,
        encoding="utf-8-sig"
    )

    stability_df.to_csv(
        os.path.join(OUTPUT_DIR, "threshold_stability.csv"),
        index=False,
        encoding="utf-8-sig"
    )

    sample_df.to_csv(
        os.path.join(OUTPUT_DIR, "sample_level_comparison.csv"),
        index=False,
        encoding="utf-8-sig"
    )

    print("\n[+] Đã xuất 5 file kết quả vào:")
    print(OUTPUT_DIR)


if __name__ == "__main__":
    main()
