
import os
import argparse
import numpy as np
import pandas as pd

from sklearn.metrics import (
    accuracy_score,
    precision_recall_fscore_support,
    confusion_matrix,
)


# ============================================================
# 1. CONFIGURATION
# ============================================================

DEFAULT_CSV = "benchmark_results_test_benchmark_old_1794230695.csv"

THRESHOLD = 0.5
REVIEW_LO, REVIEW_HI = 0.35, 0.65

# Updated weight configurations
WEIGHTS_CONFIGS = [
    (0.50, 0.50),
    (0.60, 0.40),
    (0.65, 0.35),
    (0.70, 0.30),
    (0.75, 0.25),
    (0.80, 0.20),
    (0.85, 0.15),
    (0.90, 0.10),
]

ALL_LABELS = [
    "Safe",
    "Access_Control",
    "Reentrancy",
    "Timestamp",
    "Tx_Origin",
    "Unchecked_External_Call",
]

VULNERABILITY_LABELS = [
    "Access_Control",
    "Reentrancy",
    "Timestamp",
    "Tx_Origin",
    "Unchecked_External_Call",
]


# ============================================================
# 2. DATA LOADING AND VALIDATION
# ============================================================

def parse_bool(value):
    """Convert CSV values into boolean safely."""

    if isinstance(value, bool):
        return value

    if pd.isna(value):
        return False

    if isinstance(value, (int, float)):
        return bool(value)

    value = str(value).strip().lower()

    if value in ("true", "1", "yes", "y"):
        return True

    if value in ("false", "0", "no", "n", ""):
        return False

    raise ValueError(
        f"Cannot convert '{value}' to boolean."
    )


def load_data(csv_file):
    """Load and validate benchmark CSV."""

    if not os.path.isfile(csv_file):
        raise FileNotFoundError(
            f"Không tìm thấy file CSV: {os.path.abspath(csv_file)}"
        )

    df = pd.read_csv(csv_file)

    required_columns = [
        "truth",
        "ml_risk",
        "pattern_vuln",
    ]

    missing = [
        col for col in required_columns
        if col not in df.columns
    ]

    if missing:
        raise ValueError(
            f"CSV thiếu các cột bắt buộc: {missing}\n"
            f"Các cột hiện có: {list(df.columns)}"
        )

    df = df.copy()

    # Remove rows without ground-truth labels
    df = df.dropna(subset=["truth"]).copy()

    df["truth"] = (
        df["truth"]
        .astype(str)
        .str.strip()
    )

    df["truth_norm"] = df["truth"].str.lower()

    valid_labels = {
        label.lower() for label in ALL_LABELS
    }

    invalid_labels = sorted(
        set(df["truth_norm"]) - valid_labels
    )

    if invalid_labels:
        raise ValueError(
            f"Có nhãn truth không hợp lệ: {invalid_labels}"
        )

    # Normalize ML risk
    df["ml_risk"] = pd.to_numeric(
        df["ml_risk"],
        errors="coerce"
    )

    df = df.dropna(
        subset=["ml_risk"]
    ).copy()

    if df.empty:
        raise ValueError(
            "Không còn dữ liệu hợp lệ sau khi loại bỏ giá trị thiếu."
        )

    if not df["ml_risk"].between(0, 1).all():
        raise ValueError(
            "Cột ml_risk phải nằm trong khoảng 0 đến 1."
        )

    # Normalize Pattern
    df["pattern_vuln"] = df["pattern_vuln"].apply(
        parse_bool
    )

    # Binary truth
    df["truth_binary"] = (
        df["truth_norm"] != "safe"
    )

    # Normalize ML predicted class if available
    if "ml_pred" in df.columns:
        df["ml_pred"] = (
            df["ml_pred"]
            .fillna("")
            .astype(str)
            .str.strip()
        )

        df["ml_pred_norm"] = df["ml_pred"].str.lower()

    return df.reset_index(drop=True)


# ============================================================
# 3. BINARY CLASSIFICATION METRICS
# ============================================================

def calc(y_true, y_pred):
    """Calculate binary classification metrics."""

    y_true = np.asarray(y_true, dtype=bool)
    y_pred = np.asarray(y_pred, dtype=bool)

    tp = int(np.sum(y_true & y_pred))
    fp = int(np.sum(~y_true & y_pred))
    fn = int(np.sum(y_true & ~y_pred))
    tn = int(np.sum(~y_true & ~y_pred))

    precision, recall, f1, _ = (
        precision_recall_fscore_support(
            y_true,
            y_pred,
            average="binary",
            zero_division=0,
        )
    )

    accuracy = accuracy_score(
        y_true,
        y_pred
    )

    fpr = (
        fp / (fp + tn)
        if (fp + tn) > 0
        else 0.0
    )

    specificity = (
        tn / (tn + fp)
        if (tn + fp) > 0
        else 0.0
    )

    return {
        "Accuracy": float(accuracy),
        "Precision": float(precision),
        "Recall": float(recall),
        "F1": float(f1),
        "FPR": float(fpr),
        "Specificity": float(specificity),
        "TP": tp,
        "FP": fp,
        "FN": fn,
        "TN": tn,
    }


# ============================================================
# 4. HYBRID EVALUATION
# ============================================================

def evaluate_weights(df, w_ml, w_pat):
    """
    Hybrid score:

        S_H = W_ML * S_ML + W_PM * S_PM

    S_ML = ml_risk
    S_PM = 1 if Pattern detects vulnerability, otherwise 0

    Vulnerable if S_H >= THRESHOLD.
    """

    ml_risk = df["ml_risk"].to_numpy(dtype=float)

    pattern = df["pattern_vuln"].to_numpy(dtype=bool)

    truth = df["truth_binary"].to_numpy(dtype=bool)

    hybrid_score = (
        w_ml * ml_risk
        + w_pat * pattern.astype(float)
    )

    hybrid_pred = (
        hybrid_score >= THRESHOLD
    )

    metrics = calc(
        truth,
        hybrid_pred
    )

    config = (
        f"{int(w_ml * 100)}/{int(w_pat * 100)}"
    )

    metrics["W_ML"] = w_ml
    metrics["W_PM"] = w_pat
    metrics["Cấu hình"] = config

    return metrics, hybrid_score, hybrid_pred


# ============================================================
# 5. ML THRESHOLD ANALYSIS
# ============================================================

def calculate_ml_threshold(w_ml, w_pm):
    """Calculate the ML risk required for Hybrid detection."""

    if w_ml <= 0:
        return {
            "Pattern=True": "Không phụ thuộc ML",
            "Pattern=False": "Không thể đạt ngưỡng",
        }

    threshold_true = (
        THRESHOLD - w_pm
    ) / w_ml

    threshold_false = (
        THRESHOLD / w_ml
    )

    if threshold_true <= 0:
        result_true = "Luôn cảnh báo"
    elif threshold_true > 1:
        result_true = "Không thể đạt ngưỡng"
    else:
        result_true = f"ML >= {threshold_true:.3f}"

    if threshold_false > 1:
        result_false = "Không thể đạt ngưỡng"
    else:
        result_false = f"ML >= {threshold_false:.3f}"

    return {
        "Pattern=True": result_true,
        "Pattern=False": result_false,
    }


# ============================================================
# 6. COMPARE ALL BINARY METHODS
# ============================================================

def compare_methods(df):

    truth = df["truth_binary"].to_numpy(dtype=bool)

    ml_risk = df["ml_risk"].to_numpy(dtype=float)

    pattern = df["pattern_vuln"].to_numpy(dtype=bool)

    ml_pred = (
        ml_risk >= THRESHOLD
    )

    pattern_pred = pattern

    or_pred = (
        ml_pred | pattern_pred
    )

    results = []
    predictions = {}

    # Pattern
    metrics = calc(truth, pattern_pred)
    metrics["Cấu hình"] = "Pattern"
    results.append(metrics)

    predictions["Pattern"] = pattern_pred

    # ML
    metrics = calc(truth, ml_pred)
    metrics["Cấu hình"] = "ML"
    results.append(metrics)

    predictions["ML"] = ml_pred

    # Hybrid configurations
    for w_ml, w_pat in WEIGHTS_CONFIGS:

        metrics, score, pred = evaluate_weights(
            df,
            w_ml,
            w_pat
        )

        results.append(metrics)

        config = (
            f"{int(w_ml * 100)}/{int(w_pat * 100)}"
        )

        predictions[config] = pred

    # OR baseline
    metrics = calc(truth, or_pred)
    metrics["Cấu hình"] = "OR baseline"
    results.append(metrics)

    predictions["OR baseline"] = or_pred

    result_df = pd.DataFrame(results)

    columns = [
        "Cấu hình",
        "Accuracy",
        "Precision",
        "Recall",
        "F1",
        "FPR",
        "Specificity",
        "TP",
        "FP",
        "FN",
        "TN",
        "W_ML",
        "W_PM",
    ]

    result_df = result_df[columns]

    return result_df, predictions


# ============================================================
# 7. PER-VULNERABILITY DETECTION RECALL
# ============================================================

def analyze_per_class(df, predictions):
    """
    Evaluate detection Recall for each vulnerability type.

    Hybrid is binary, so this is detection Recall,
    NOT six-class classification Recall.
    """

    rows = []

    for label in VULNERABILITY_LABELS:

        mask = (
            df["truth_norm"] == label.lower()
        ).to_numpy()

        count = int(mask.sum())

        if count == 0:
            continue

        row = {
            "Loại lỗ hổng": label,
            "Số file": count,
        }

        for method, pred in predictions.items():

            recall = float(
                np.mean(pred[mask])
            )

            row[f"{method} Recall"] = recall

        rows.append(row)

    if not rows:
        return pd.DataFrame()

    return (
        pd.DataFrame(rows)
        .set_index("Loại lỗ hổng")
        .round(4)
    )


# ============================================================
# 8. SIX-CLASS ML CLASSIFICATION
# ============================================================

def analyze_multiclass_ml(df):
    """
    Evaluate the original six-class ML prediction.

    Requires ml_pred in the benchmark CSV.
    Hybrid does not produce six-class labels.
    """

    if "ml_pred_norm" not in df.columns:
        print(
            "\n[WARNING] CSV không có cột ml_pred. "
            "Bỏ qua đánh giá phân loại 6 lớp."
        )

        return None, None

    valid_labels = {
        label.lower() for label in ALL_LABELS
    }

    pred_valid = df["ml_pred_norm"].isin(
        valid_labels
    )

    invalid_count = int((~pred_valid).sum())

    if invalid_count:
        print(
            f"\n[WARNING] Có {invalid_count} dòng ml_pred "
            "không thuộc 6 nhãn hợp lệ. "
            "Các dòng này được loại khỏi báo cáo 6 lớp."
        )

    data = df.loc[pred_valid].copy()

    if data.empty:
        print(
            "\n[WARNING] Không có dự đoán ML hợp lệ."
        )
        return None, None

    y_true = data["truth_norm"].to_numpy()
    y_pred = data["ml_pred_norm"].to_numpy()

    labels = [
        label.lower() for label in ALL_LABELS
    ]

    precision, recall, f1, support = (
        precision_recall_fscore_support(
            y_true,
            y_pred,
            labels=labels,
            zero_division=0,
        )
    )

    class_rows = []

    for i, label in enumerate(ALL_LABELS):

        class_rows.append({
            "Class": label,
            "Precision": precision[i],
            "Recall": recall[i],
            "F1": f1[i],
            "Support": int(support[i]),
        })

    class_df = pd.DataFrame(class_rows)

    macro = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=labels,
        average="macro",
        zero_division=0,
    )

    weighted = precision_recall_fscore_support(
        y_true,
        y_pred,
        labels=labels,
        average="weighted",
        zero_division=0,
    )

    summary_df = pd.DataFrame([
        {
            "Average": "Macro",
            "Precision": macro[0],
            "Recall": macro[1],
            "F1": macro[2],
        },
        {
            "Average": "Weighted",
            "Precision": weighted[0],
            "Recall": weighted[1],
            "F1": weighted[2],
        },
    ])

    # Confusion matrix
    cm = confusion_matrix(
        y_true,
        y_pred,
        labels=labels,
    )

    cm_df = pd.DataFrame(
        cm,
        index=ALL_LABELS,
        columns=ALL_LABELS,
    )

    return (
        class_df.round(4),
        summary_df.round(4),
        cm_df,
        data,
    )


# ============================================================
# 9. REVIEW ANALYSIS FOR EVERY CONFIGURATION
# ============================================================

def analyze_review(df, predictions):
    """
    Review rule:

    1. Pattern detects vulnerability but Hybrid does not.
    2. ML risk lies within REVIEW_LO and REVIEW_HI.

    Evaluate each Hybrid configuration independently.
    """

    truth = df["truth_binary"].to_numpy(dtype=bool)

    ml_risk = df["ml_risk"].to_numpy(dtype=float)

    pattern = df["pattern_vuln"].to_numpy(dtype=bool)

    ml_pred = (
        ml_risk >= THRESHOLD
    )

    ml_wrong = (
        ml_pred != truth
    )

    ml_fn = (
        truth & ~ml_pred
    )

    ml_uncertain = (
        (ml_risk >= REVIEW_LO)
        & (ml_risk <= REVIEW_HI)
    )

    summary_rows = []
    review_details = []

    for w_ml, w_pat in WEIGHTS_CONFIGS:

        config = (
            f"{int(w_ml * 100)}/{int(w_pat * 100)}"
        )

        hybrid_pred = predictions[config]

        pattern_disagreement = (
            pattern & ~hybrid_pred
        )

        review_flag = (
            pattern_disagreement | ml_uncertain
        )

        flagged_wrong = (
            ml_wrong & review_flag
        )

        missed_flagged = (
            ml_fn & review_flag
        )

        wrong_count = int(ml_wrong.sum())
        flagged_wrong_count = int(flagged_wrong.sum())

        review_count = int(review_flag.sum())

        summary_rows.append({
            "Cấu hình": config,
            "ML sai": wrong_count,
            "ML sai được Review": flagged_wrong_count,
            "Tỷ lệ phát hiện lỗi ML": (
                flagged_wrong_count / wrong_count
                if wrong_count else 0.0
            ),
            "ML bỏ sót lỗ hổng": int(ml_fn.sum()),
            "Bỏ sót được Review": int(missed_flagged.sum()),
            "Tổng Review": review_count,
            "Tỷ lệ Review": float(review_flag.mean()),
        })

        review_df = df.loc[
            review_flag
        ].copy()

        if review_df.empty:
            continue

        detail = pd.DataFrame({
            "file": (
                review_df["file"].values
                if "file" in review_df.columns
                else review_df.index.astype(str)
            ),
            "truth": review_df["truth"].values,
            "ml_risk": review_df["ml_risk"].values,
            "pattern_vuln": review_df["pattern_vuln"].values,
            "ml_prediction": np.where(
                ml_pred[review_flag],
                "Vulnerable",
                "Safe",
            ),
            "hybrid_prediction": np.where(
                hybrid_pred[review_flag],
                "Vulnerable",
                "Safe",
            ),
            "actual": np.where(
                truth[review_flag],
                "Vulnerable",
                "Safe",
            ),
            "ml_wrong": ml_wrong[review_flag],
            "is_missed_vulnerability": ml_fn[review_flag],
            "configuration": config,
        })

        review_details.append(detail)

    summary_df = pd.DataFrame(
        summary_rows
    )

    details_df = (
        pd.concat(review_details, ignore_index=True)
        if review_details
        else pd.DataFrame()
    )

    return summary_df, details_df


# ============================================================
# 10. DISAGREEMENT ANALYSIS
# ============================================================

def analyze_disagreement(df, predictions):

    ml_pred = predictions["ML"]
    pattern_pred = predictions["Pattern"]

    disagreement = (
        ml_pred != pattern_pred
    )

    cross_table = pd.crosstab(
        pd.Series(pattern_pred, name="Pattern"),
        pd.Series(ml_pred, name="ML"),
    )

    return disagreement, cross_table


# ============================================================
# 11. THRESHOLD REPORT
# ============================================================

def create_threshold_report():

    rows = []

    for w_ml, w_pat in WEIGHTS_CONFIGS:

        thresholds = calculate_ml_threshold(
            w_ml,
            w_pat
        )

        rows.append({
            "W_ML": w_ml,
            "W_PM": w_pat,
            "Pattern=True": thresholds["Pattern=True"],
            "Pattern=False": thresholds["Pattern=False"],
        })

    return pd.DataFrame(rows)


# ============================================================
# 12. PERFORMANCE REPORT
# ============================================================

def analyze_performance(df):

    time_columns = [
        "ml_time",
        "pattern_time",
        "hybrid_time",
        "slither_time",
    ]

    available = [
        col for col in time_columns
        if col in df.columns
    ]

    if not available:
        return None

    rows = []

    for col in available:

        values = pd.to_numeric(
            df[col],
            errors="coerce"
        ).dropna()

        if values.empty:
            continue

        # Benchmark time columns are generally seconds.
        rows.append({
            "Method": col,
            "Samples": len(values),
            "Mean (ms)": values.mean() * 1000,
            "Median (ms)": values.median() * 1000,
            "Max (ms)": values.max() * 1000,
        })

    if not rows:
        return None

    return pd.DataFrame(rows).round(3)


# ============================================================
# 13. MAIN
# ============================================================

def main():

    parser = argparse.ArgumentParser(
        description=(
            "Comprehensive Hybrid Weight Sensitivity Analysis"
        )
    )

    parser.add_argument(
        "csv_file",
        nargs="?",
        default=DEFAULT_CSV,
        help="Đường dẫn benchmark CSV.",
    )

    args = parser.parse_args()

    csv_file = args.csv_file

    print("=" * 78)
    print("COMPREHENSIVE HYBRID WEIGHT SENSITIVITY ANALYSIS")
    print("=" * 78)

    print(f"\nFile đầu vào: {csv_file}")

    # --------------------------------------------------------
    # Load data
    # --------------------------------------------------------

    df = load_data(csv_file)

    truth = df["truth_binary"].to_numpy(dtype=bool)

    print(f"Số file hợp lệ: {len(df)}")
    print(f"Số file Vulnerable: {int(truth.sum())}")
    print(f"Số file Safe: {int((~truth).sum())}")

    # --------------------------------------------------------
    # Binary comparison
    # --------------------------------------------------------

    result_df, predictions = compare_methods(df)

    print("\n" + "=" * 78)
    print("1. ĐÁNH GIÁ PHÁT HIỆN NHỊ PHÂN")
    print("=" * 78)

    print(result_df.round(4).to_string(index=False))

    # --------------------------------------------------------
    # Per-class detection Recall
    # --------------------------------------------------------

    per_class_df = analyze_per_class(
        df,
        predictions
    )

    print("\n" + "=" * 78)
    print("2. RECALL PHÁT HIỆN THEO TỪNG LOẠI LỖ HỔNG")
    print("=" * 78)

    if not per_class_df.empty:
        print(per_class_df.to_string())

    # --------------------------------------------------------
    # Six-class ML evaluation
    # --------------------------------------------------------

    multiclass_result = analyze_multiclass_ml(df)

    class_df = None
    summary_df = None
    cm_df = None
    multiclass_data = None

    if multiclass_result[0] is not None:

        class_df, summary_df, cm_df, multiclass_data = (
            multiclass_result
        )

        print("\n" + "=" * 78)
        print("3. ĐÁNH GIÁ PHÂN LOẠI 6 LỚP CỦA ML")
        print("=" * 78)

        print("\nPrecision / Recall / F1 theo lớp:")
        print(class_df.to_string(index=False))

        print("\nMacro / Weighted Average:")
        print(summary_df.to_string(index=False))

        print("\nConfusion Matrix:")
        print(cm_df.to_string())

    # --------------------------------------------------------
    # Threshold report
    # --------------------------------------------------------

    threshold_df = create_threshold_report()

    print("\n" + "=" * 78)
    print("4. NGƯỠNG ML THEO TỪNG CẤU HÌNH")
    print("=" * 78)

    print(threshold_df.to_string(index=False))

    # --------------------------------------------------------
    # Disagreement
    # --------------------------------------------------------

    disagreement, cross_table = analyze_disagreement(
        df,
        predictions
    )

    print("\n" + "=" * 78)
    print("5. PHÂN TÍCH BẤT ĐỒNG PATTERN / ML")
    print("=" * 78)

    print(
        f"Bất đồng: {int(disagreement.sum())}/{len(df)} "
        f"({disagreement.mean():.2%})"
    )

    print("\nBảng đối chiếu:")
    print(cross_table.to_string())

    # --------------------------------------------------------
    # Review
    # --------------------------------------------------------

    review_summary, review_details = analyze_review(
        df,
        predictions
    )

    print("\n" + "=" * 78)
    print("6. ĐÁNH GIÁ REVIEW THEO TỪNG CẤU HÌNH")
    print("=" * 78)

    print(review_summary.round(4).to_string(index=False))

    if not review_details.empty:

        print("\nDanh sách file cần Review:")

        print(
            review_details.to_string(index=False)
        )

    # --------------------------------------------------------
    # Performance
    # --------------------------------------------------------

    performance_df = analyze_performance(df)

    if performance_df is not None:

        print("\n" + "=" * 78)
        print("7. HIỆU NĂNG XỬ LÝ")
        print("=" * 78)

        print(performance_df.to_string(index=False))

    # --------------------------------------------------------
    # Export CSV
    # --------------------------------------------------------

    output_dir = os.path.dirname(
        os.path.abspath(csv_file)
    )

    input_basename = os.path.splitext(
        os.path.basename(csv_file)
    )[0]

    outputs = {}

    def save_csv(data, suffix):

        path = os.path.join(
            output_dir,
            f"{suffix}_{input_basename}.csv"
        )

        data.to_csv(
            path,
            index=False,
            encoding="utf-8-sig"
        )

        outputs[suffix] = path

    # Binary metrics
    save_csv(
        result_df,
        "weight_sensitivity"
    )

    # Per-class detection Recall
    if not per_class_df.empty:

        per_class_export = (
            per_class_df
            .reset_index()
        )

        save_csv(
            per_class_export,
            "weight_per_class_recall"
        )

    # Threshold
    save_csv(
        threshold_df,
        "weight_thresholds"
    )

    # Review summary
    save_csv(
        review_summary,
        "weight_review_summary"
    )

    # Review details
    if not review_details.empty:

        save_csv(
            review_details,
            "weight_review_details"
        )

    # Six-class ML
    if class_df is not None:

        save_csv(
            class_df,
            "ml_multiclass_report"
        )

        save_csv(
            summary_df,
            "ml_multiclass_summary"
        )

        cm_export = (
            cm_df
            .rename_axis("Actual")
            .reset_index()
        )

        save_csv(
            cm_export,
            "ml_multiclass_confusion"
        )

        # Wrong ML predictions
        wrong_mask = (
            multiclass_data["truth_norm"]
            != multiclass_data["ml_pred_norm"]
        )

        wrong_df = multiclass_data.loc[
            wrong_mask
        ].copy()

        wrong_columns = [
            col for col in [
                "file",
                "truth",
                "ml_pred",
                "ml_conf",
                "ml_risk",
            ]
            if col in wrong_df.columns
        ]

        save_csv(
            wrong_df[wrong_columns],
            "ml_multiclass_errors"
        )

    # Performance
    if performance_df is not None:

        save_csv(
            performance_df,
            "benchmark_performance"
        )

    # --------------------------------------------------------
    # Finish
    # --------------------------------------------------------

    print("\n" + "=" * 78)
    print("HOÀN TẤT")
    print("=" * 78)

    for name, path in outputs.items():
        print(f"[+] {name}: {path}")


if __name__ == "__main__":
    main()
