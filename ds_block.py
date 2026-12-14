# =====================================================================================================
# HỆ HỖ TRỢ RA QUYẾT ĐỊNH - KHỐI XỬ LÝ (không có giao diện)
#
# CÁCH DÁN VÀO app.py (3 bước):
#   1. Dán TOÀN BỘ nội dung tệp này vào app.py, SAU dòng  app = Flask(__name__)  và TRƯỚC  if __name__ == "__main__":
#   2. Không cần sửa gì khác: khối tự đăng ký Blueprint ở cuối (app.register_blueprint(ds_bp)).
#   3. Tạo templates/decision.html (giao diện sẽ làm sau). Trang nằm ở /decision, dữ liệu qua các API /ds/api/...
#
# Mọi tên đều có tiền tố ds_ / DS_ nên không đụng vào code cũ. Mô hình, benchmark.py và khối này dùng chung cấu hình:
#   ngưỡng 0.5; Hybrid = 0.8 x S_ML + 0.2 x S_PM; S_ML = 1 - P(Safe); dải rà soát 0.35-0.65.
# Tệp tải lên lưu RIÊNG trong uploaded_eval/ (không đụng tới dataset/).
# =====================================================================================================
import csv
import hashlib
import io
import json
import os
import re
import sys
import threading
import time
import uuid
from datetime import datetime

import joblib
import numpy as np
from flask import Blueprint, Response, jsonify, render_template, request
from jinja2 import TemplateNotFound

DS_ROOT = os.path.dirname(os.path.abspath(__file__))
for _p in (os.path.join(DS_ROOT, "ml"), DS_ROOT):
    if _p not in sys.path:
        sys.path.append(_p)
import features as ds_features  # noqa: E402,F401  (cần để nạp pipeline: KeywordCounts, normalize)
try:
    from ml.preprocess import preprocess_code as ds_preprocess  # noqa: E402
except ModuleNotFoundError:
    from preprocess import preprocess_code as ds_preprocess  # noqa: E402
import detector as ds_detector  # noqa: E402

# ---------------------------------------------------------------------------------------- cấu hình
DS_THRESHOLD = 0.5
DS_W_ML, DS_W_PM = 0.8, 0.2
DS_REVIEW_LO, DS_REVIEW_HI = 0.35, 0.65
DS_DETECTOR_SHA256_FROZEN = "01BB9AC2ACEFD41ACFD7FB312586F8632DD6661E8C5CC2C3044801F5160C3B18"
DS_LABELS = ["Safe", "Reentrancy", "Access_Control", "Timestamp", "Tx_Origin", "Unchecked_External_Call"]

DS_PIPELINE_PATH = os.path.join(DS_ROOT, "models", "pipeline.pkl")
DS_DATASET_PATH = os.path.join(DS_ROOT, "dataset", "processed", "dataset.csv")
DS_EVAL_DIR = os.path.join(DS_ROOT, "uploaded_eval")
DS_FILES_DIR = os.path.join(DS_EVAL_DIR, "files")
DS_RECORDS_PATH = os.path.join(DS_EVAL_DIR, "records.json")
os.makedirs(DS_FILES_DIR, exist_ok=True)
DS_LOCK = threading.Lock()
DS_MAX_FILE_BYTES = 2 * 1024 * 1024

# Màu: trả về tên ngữ cảnh của Bootstrap (danger / warning / success / info / secondary) để template dùng
# trực tiếp, ví dụ class="badge text-bg-{{ bs }}". Nhờ vậy màu luôn đồng bộ với giao diện Bootstrap của web.
DS_LEVEL_UI = {"high": {"text": "Cần xem xét kỹ", "bs": "danger"},
               "mid": {"text": "Nên rà soát", "bs": "warning"},
               "low": {"text": "Chưa thấy dấu hiệu", "bs": "success"}}
DS_SEV_BS = {"CRITICAL": "danger", "HIGH": "warning", "MEDIUM": "info", "LOW": "secondary"}

# ---------------------------------------------------------------------------------------- nạp mô hình
DS_PIPE, DS_CLASSES, DS_SAFE_IDX, DS_ML_ERROR = None, [], None, None
try:
    DS_PIPE = joblib.load(DS_PIPELINE_PATH)
    DS_CLASSES = list(DS_PIPE.named_steps["rf"].classes_)
    DS_SAFE_IDX = DS_CLASSES.index("Safe")
except Exception as _exc:  # noqa: BLE001
    DS_ML_ERROR = f"{type(_exc).__name__}: {_exc}"


def ds_norm_hash(code):
    """Cùng cách băm với train.py: bỏ comment và khoảng trắng."""
    s = re.sub(r"\s+", "", ds_features.strip_comments(code))
    return hashlib.md5(s.encode("utf-8", errors="ignore")).hexdigest()


DS_TRAIN_HASHES = set()
try:
    import pandas as pd
    DS_TRAIN_HASHES = {ds_norm_hash(str(c)) for c in pd.read_csv(DS_DATASET_PATH)["code"]}
except Exception:  # noqa: BLE001
    pass


def ds_file_sha256(path):
    with open(path, "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest().upper()


try:
    DS_DETECTOR_SHA256_NOW = ds_file_sha256(os.path.join(DS_ROOT, "detector.py"))
except Exception:  # noqa: BLE001
    DS_DETECTOR_SHA256_NOW = ""

# ---------------------------------------------------------------------------------------- khuyến nghị (ngắn gọn)
DS_GUIDE = {
    "Reentrancy": {"vi": "Tái nhập (Reentrancy)",
                   "why": "Gọi ra ngoài trước khi cập nhật trạng thái nên có thể bị gọi lại để rút tiền nhiều lần.",
                   "fix": ["Cập nhật số dư trước khi gọi ra ngoài (Checks-Effects-Interactions).",
                           "Dùng nonReentrant (ReentrancyGuard)."]},
    "Access_Control": {"vi": "Kiểm soát truy cập",
                       "why": "Hàm quyền cao có thể bị tài khoản bất kỳ gọi.",
                       "fix": ["Thêm onlyOwner hoặc phân quyền theo vai trò.",
                               "Solidity cũ: dùng constructor đúng cú pháp."]},
    "Unchecked_External_Call": {"vi": "Lời gọi ngoài không kiểm tra kết quả",
                                "why": "call/send trả về false khi thất bại, bỏ qua sẽ chạy tiếp với trạng thái sai.",
                                "fix": ["Kiểm tra giá trị trả về: require(ok).",
                                        "Dùng Address.sendValue hoặc xử lý lỗi rõ ràng."]},
    "Timestamp": {"vi": "Phụ thuộc thời gian khối",
                  "why": "Người đào khối chỉnh được block.timestamp trong biên độ nhỏ.",
                  "fix": ["Không dùng block.timestamp/now làm ngẫu nhiên.",
                          "Chấp nhận sai số vài chục giây khi so mốc thời gian."]},
    "Tx_Origin": {"vi": "Dùng tx.origin để xác thực",
                  "why": "Hợp đồng độc hại có thể lừa chủ sở hữu và vượt qua kiểm tra (phishing).",
                  "fix": ["Dùng msg.sender thay cho tx.origin."]},
}

DS_HINTS = [
    (re.compile(r"\.\s*(?:call|delegatecall|staticcall)\b"), "lời gọi mức thấp"),
    (re.compile(r"\.\s*send\s*\("), "send() cần kiểm tra kết quả"),
    (re.compile(r"\bselfdestruct\b|\bsuicide\b"), "hủy hợp đồng"),
    (re.compile(r"\btx\s*\.\s*origin\b"), "tx.origin"),
    (re.compile(r"\bblock\s*\.\s*timestamp\b|\bnow\b"), "thời gian khối"),
    (re.compile(r"\bassembly\b"), "assembly"),
]

# ---------------------------------------------------------------------------------------- số liệu chuẩn bị sẵn
# counts = [TP, FP, FN, TN]; Hybrid 80/20, ngưỡng 0.5. Pattern/Hybrid được xây dựng trên chính các bộ này (lạc quan); ML độc lập.
DS_BENCH = {
    "binary": {
        "A": {"title": "Bộ A (56 tệp)", "modes": {"Pattern": [17, 5, 5, 29], "ML": [21, 5, 1, 29], "Hybrid": [22, 5, 0, 29]}},
        "B": {"title": "Bộ B (42 tệp)", "modes": {"Pattern": [20, 0, 1, 21], "ML": [20, 1, 1, 20], "Hybrid": [21, 1, 0, 20]}},
        "All": {"title": "Bộ gộp (98 tệp)", "modes": {"Pattern": [37, 5, 6, 50], "ML": [41, 6, 2, 49], "Hybrid": [43, 6, 0, 49]}},
        "SlitherAll": {"title": "Có Slither (56 tệp phân tích được)",
                       "modes": {"Slither": [30, 1, 11, 14], "Pattern": [35, 1, 6, 14], "ML": [39, 5, 2, 10], "Hybrid": [41, 5, 0, 10]}},
    },
    "recall_by_class": {
        "classes": ["Access_Control", "Reentrancy", "Timestamp", "Tx_Origin", "Unchecked_External_Call"],
        "support": [10, 18, 3, 5, 7],
        "Pattern": [0.8000, 0.9444, 0.3333, 1.0, 0.8571],
        "ML": [0.9000, 1.0, 0.6667, 1.0, 1.0],
        "Hybrid": [1.0, 1.0, 1.0, 1.0, 1.0],
    },
    "ml_6class": {
        "labels": ["Safe", "Access_Control", "Reentrancy", "Timestamp", "Tx_Origin", "Unchecked_External_Call"],
        "precision": [0.8929, 0.5714, 0.9231, 1.0, 0.8333, 0.3571],
        "recall": [0.9091, 0.4000, 0.6667, 0.6667, 1.0, 0.7143],
        "f1": [0.9009, 0.4706, 0.7742, 0.8000, 0.9091, 0.4762],
        "support": [55, 10, 18, 3, 5, 7],
        "accuracy": 0.7959, "macro_f1": 0.7218,
        "confusion": [[50, 3, 1, 0, 0, 1], [2, 4, 0, 0, 1, 3], [1, 0, 12, 0, 0, 5],
                      [1, 0, 0, 2, 0, 0], [0, 0, 0, 0, 5, 0], [2, 0, 0, 0, 0, 5]],
    },
    "data": {
        "train_total": 253, "train_groups": 222, "train": 203, "test": 50,
        "train_classes": {"Safe": 58, "Timestamp": 51, "Tx_Origin": 48, "Unchecked_External_Call": 39,
                          "Access_Control": 29, "Reentrancy": 28},
        "test_classes": {"Access_Control": 5, "Reentrancy": 5, "Safe": 12, "Timestamp": 10,
                         "Tx_Origin": 10, "Unchecked_External_Call": 8},
        "benchmark_total": 98, "benchmark_sets": {"A": 56, "B": 42},
        "benchmark_classes": {"Safe": 55, "Reentrancy": 18, "Access_Control": 10, "Unchecked_External_Call": 7,
                              "Tx_Origin": 5, "Timestamp": 3},
        "cv": {"accuracy": [87.74, 4.01], "f1_macro": [86.40, 6.33]}, "test_accuracy": 90.00,
        "removed_for_leakage": 46,
    },
    "timing_ms": {"Pattern": 3.16, "ML": 59.73, "Hybrid": 62.90, "Slither": 2336.76},
}


# ---------------------------------------------------------------------------------------- phân tích một tệp
def ds_ml_level(risk):
    if risk < DS_REVIEW_LO:
        return "low"
    return "mid" if risk <= DS_REVIEW_HI else "high"


def ds_analyze_raw(raw):
    """Chạy Pattern, ML, Hybrid TÁCH BIỆT trên một mã nguồn (cùng cấu hình với ml/benchmark.py)."""
    out = {"ml": None, "hybrid": None}
    t0 = time.perf_counter()
    findings = ds_detector.PatternDetector.detect(raw)
    pattern_ms = (time.perf_counter() - t0) * 1000
    pattern_vuln = len(findings) > 0
    for f in findings:
        f["sev_bs"] = DS_SEV_BS.get(f.get("severity"), "secondary")
        f["fix"] = (DS_GUIDE.get(f.get("type")) or {}).get("fix", [])
    out["pattern"] = {"vuln": pattern_vuln, "n": len(findings), "ms": pattern_ms, "findings": findings,
                      "risk": ds_detector.SmartContractDetector._calculate_risk(findings)}
    if DS_PIPE is None:
        return out

    ml_in = ds_preprocess(raw)
    t0 = time.perf_counter()
    proba = DS_PIPE.predict_proba([ml_in])[0]
    ml_ms = (time.perf_counter() - t0) * 1000
    probs = {c: float(p) for c, p in zip(DS_CLASSES, proba)}
    risk = float(1.0 - proba[DS_SAFE_IDX])
    vuln_probs = {c: p for c, p in probs.items() if c != "Safe"}
    top = max(vuln_probs, key=vuln_probs.get) if vuln_probs else None
    ml_lv = ds_ml_level(risk)
    out["ml"] = {"probs": sorted([{"cls": c, "p": p} for c, p in probs.items()], key=lambda x: -x["p"]),
                 "pred": DS_CLASSES[int(np.argmax(proba))], "conf": float(np.max(proba)), "risk": risk,
                 "risk_pct": round(risk * 100, 1), "vuln": risk >= DS_THRESHOLD, "level": ml_lv,
                 "level_bs": DS_LEVEL_UI[ml_lv]["bs"], "ms": ml_ms,
                 "top_vuln": {"cls": top, "p": vuln_probs[top]} if top else None}

    ml_part, pm_part = DS_W_ML * risk, DS_W_PM * float(pattern_vuln)
    score = ml_part + pm_part
    hybrid_vuln = score >= DS_THRESHOLD
    reasons = []
    if pattern_vuln and not hybrid_vuln:
        reasons.append("Pattern báo nhưng điểm kết hợp dưới ngưỡng")
    if DS_REVIEW_LO <= risk <= DS_REVIEW_HI:
        reasons.append("Điểm ML gần ngưỡng")
    level = "high" if hybrid_vuln else ("mid" if reasons else "low")
    out["hybrid"] = {
        "score": score, "score_pct": round(score * 100, 1), "threshold_pct": DS_THRESHOLD * 100,
        "vuln": hybrid_vuln, "review": bool(reasons), "reasons": reasons, "level": level, "ui": DS_LEVEL_UI[level],
        "parts": {"ml": ml_part, "pattern": pm_part},
        "weights": {"ml": DS_W_ML, "pattern": DS_W_PM}, "ms": pattern_ms + ml_ms,
    }
    return out


def ds_code_hints(raw):
    hints = []
    for i, line in enumerate(ds_detector.remove_comments(raw).splitlines(), 1):
        notes = [note for rx, note in DS_HINTS if rx.search(line)]
        if notes:
            hints.append({"line": i, "note": "; ".join(notes)})
    return hints


def ds_extract_features(raw):
    """Mẫu đặc trưng của một tệp: cấu trúc mã (cho Pattern) và TF-IDF, từ khóa (cho ML)."""
    out = {}
    try:
        clean = ds_detector.remove_comments(raw)
        funcs = ds_detector.extract_functions(clean)
        svars = ds_detector.extract_state_variables(clean, funcs)
        calls = [clean.count("\n", 0, m.start()) + 1 for m in ds_detector.PatternDetector.EXTERNAL_CALL.finditer(clean)]
        pragma = re.search(r"\bpragma\s+solidity\s+([^;]+);", clean)
        out["structural"] = [
            ["Số dòng", len(raw.splitlines())],
            ["Phiên bản pragma", pragma.group(1).strip() if pragma else "—"],
            ["Số hàm trích được", len(funcs)],
            ["Số biến trạng thái", len(svars)],
            ["Lời gọi call / delegatecall / staticcall", len(calls)],
            ["Dòng có lời gọi mức thấp", ", ".join(map(str, calls)) or "—"],
            ["require / assert", len(re.findall(r"\b(?:require|assert)\s*\(", clean))],
            ["msg.sender", len(re.findall(r"\bmsg\s*\.\s*sender\b", clean))],
            ["tx.origin", len(re.findall(r"\btx\s*\.\s*origin\b", clean))],
            ["block.timestamp / now", len(re.findall(r"\bblock\s*\.\s*timestamp\b|\bnow\b", clean))],
            ["modifier", len(re.findall(r"\bmodifier\s+\w+", clean))],
            ["payable", len(re.findall(r"\bpayable\b", clean))],
        ]
        out["state_vars"] = svars[:20]
        funcs_out = []
        for f in funcs:
            vis = re.search(r"\b(public|external|internal|private)\b", f.get("signature", "") or "")
            funcs_out.append({"name": f["name"] or "(fallback)", "visibility": vis.group(1) if vis else "—",
                              "line": f["start_line"]})
        out["functions"] = funcs_out
    except Exception as exc:  # noqa: BLE001
        out["structural_error"] = f"{type(exc).__name__}: {exc}"

    if DS_PIPE is None:
        out["ml_error"] = "Mô hình ML chưa nạp."
        return out
    try:
        ml_in = ds_preprocess(raw)
        out["cleaned_excerpt"] = ml_in[:1500]
        out["cleaned_len"] = len(ml_in)
        parts = dict(DS_PIPE.named_steps["features"].transformer_list)
        tfidf, kw = parts.get("tfidf"), parts.get("kw")
        if tfidf is not None:
            X = tfidf.transform([ml_in]).tocsr()
            names = tfidf.get_feature_names_out()
            order = np.argsort(-X.data)[:15]
            out["tfidf_top"] = [{"term": str(names[X.indices[i]]), "weight": round(float(X.data[i]), 4)} for i in order]
            out["tfidf_dim"] = int(len(names))
            out["tfidf_nonzero"] = int(X.nnz)
        if kw is not None:
            V = kw.transform([ml_in])
            arr = np.asarray(V.todense()).ravel() if hasattr(V, "todense") else np.asarray(V).ravel()
            names_kw = None
            if hasattr(kw, "get_feature_names_out"):
                try:
                    names_kw = [str(x) for x in kw.get_feature_names_out()]
                except Exception:  # noqa: BLE001
                    names_kw = None
            if not names_kw:
                for attr in ("feature_names_", "feature_names", "keywords", "KEYWORDS", "patterns", "PATTERNS"):
                    v = getattr(kw, attr, None)
                    if v is not None:
                        try:
                            names_kw = [str(x) for x in (v.keys() if isinstance(v, dict) else v)]
                        except TypeError:
                            names_kw = None
                        if names_kw:
                            break
            if not names_kw or len(names_kw) != len(arr):
                names_kw = [f"kw_{i}" for i in range(len(arr))]
            out["keyword_vector"] = [{"name": n, "value": float(v)} for n, v in zip(names_kw, arr)]
    except Exception as exc:  # noqa: BLE001
        out["ml_error"] = f"{type(exc).__name__}: {exc}"
    return out


# ---------------------------------------------------------------------------------------- lưu trữ tệp tải lên
def ds_truth_from_name(name):
    """Chỉ dùng khi chọn chế độ 'theo tên tệp' (tải bộ benchmark đặt tên NN_<nhãn>_tên.sol)."""
    n = "_" + name.lower()
    if n.startswith("_swc_") and "fixed" in n:
        return "Safe"
    for key, lab in [("unchecked_external_call", "Unchecked_External_Call"), ("access_control", "Access_Control"),
                     ("reentrancy", "Reentrancy"), ("timestamp", "Timestamp"), ("tx_origin", "Tx_Origin"),
                     ("safe", "Safe")]:
        if f"_{key}_" in n:
            return lab
    return None


def ds_load_records():
    if not os.path.isfile(DS_RECORDS_PATH):
        return []
    try:
        with open(DS_RECORDS_PATH, encoding="utf-8") as fh:
            return json.load(fh)
    except Exception:  # noqa: BLE001
        return []


def ds_save_records(recs):
    tmp = DS_RECORDS_PATH + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(recs, fh, ensure_ascii=False, indent=1)
    os.replace(tmp, DS_RECORDS_PATH)


def ds_vuln_ui(v):
    if v is None:
        return {"text": "—", "bs": "secondary"}
    return {"text": "Có dấu hiệu", "bs": "danger"} if v else {"text": "Chưa thấy", "bs": "success"}


def ds_decorate(rec):
    """Thêm các trường giao diện (chữ ngắn và màu Bootstrap) vào bản ghi."""
    r = dict(rec)
    lv = rec.get("hybrid_level")
    if lv is None and rec.get("hybrid_vuln") is not None:
        lv = "high" if rec["hybrid_vuln"] else ("mid" if rec.get("hybrid_review") else "low")
    r["pattern_ui"] = ds_vuln_ui(rec.get("pattern_vuln"))
    r["ml_ui"] = ds_vuln_ui(rec.get("ml_vuln"))
    r["hybrid_ui"] = DS_LEVEL_UI[lv] if lv in DS_LEVEL_UI else {"text": "—", "bs": "secondary"}
    r["hybrid_score_pct"] = round(rec["hybrid_score"] * 100, 1) if rec.get("hybrid_score") is not None else None
    return r


def ds_mstats(tp, fp, fn, tn):
    n = tp + fp + fn + tn
    acc = (tp + tn) / n if n else None
    prec = tp / (tp + fp) if (tp + fp) else None
    rec = tp / (tp + fn) if (tp + fn) else None
    f1 = None
    if prec is not None and rec is not None:
        f1 = 2 * prec * rec / (prec + rec) if (prec + rec) > 0 else 0.0
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "n": n, "accuracy": acc, "precision": prec, "recall": rec,
            "f1": f1, "fpr": fp / (fp + tn) if (fp + tn) else None}


def ds_agreement(records):
    """So sánh ba thành phần KHÔNG cần nhãn thật: tỉ lệ cảnh báo và mức đồng thuận Pattern/ML."""
    rows = [r for r in records if r.get("pattern_vuln") is not None and r.get("ml_vuln") is not None]
    return {"n": len(rows),
            "flagged": {"Pattern": sum(1 for r in rows if r["pattern_vuln"]),
                        "ML": sum(1 for r in rows if r["ml_vuln"]),
                        "Hybrid": sum(1 for r in rows if r.get("hybrid_vuln"))},
            "same": sum(1 for r in rows if r["pattern_vuln"] == r["ml_vuln"]),
            "pattern_only": sum(1 for r in rows if r["pattern_vuln"] and not r["ml_vuln"]),
            "ml_only": sum(1 for r in rows if r["ml_vuln"] and not r["pattern_vuln"])}


def ds_compute_metrics(records, exclude_train):
    labelled = [r for r in records if r.get("truth")]
    used = [r for r in labelled if not (exclude_train and r.get("in_training"))]
    keys = {"Pattern": "pattern_vuln", "ML": "ml_vuln", "Hybrid": "hybrid_vuln"}
    modes = {}
    for mode, key in keys.items():
        tp = fp = fn = tn = 0
        for r in used:
            pred = r.get(key)
            if pred is None:
                continue
            truth_v = r["truth"] != "Safe"
            if truth_v and pred:
                tp += 1
            elif (not truth_v) and pred:
                fp += 1
            elif truth_v and not pred:
                fn += 1
            else:
                tn += 1
        times = [r.get(mode.lower() + "_ms") for r in records if r.get(mode.lower() + "_ms") is not None]
        s = ds_mstats(tp, fp, fn, tn)
        s["mean_ms"] = sum(times) / len(times) if times else None
        modes[mode] = s
    per_class = {}
    for cls in DS_LABELS[1:]:
        rows = [r for r in used if r["truth"] == cls]
        per_class[cls] = {"n": len(rows)}
        for mode, key in keys.items():
            vals = [r.get(key) for r in rows if r.get(key) is not None]
            per_class[cls][mode] = (sum(1 for v in vals if v) / len(vals)) if vals else None
    ml_rows = [r for r in used if r.get("ml_pred")]
    return {"n_total": len(records), "n_labelled": len(labelled), "n_used": len(used),
            "n_excluded_train": len(labelled) - len(used),
            "n_vuln": sum(1 for r in used if r["truth"] != "Safe"),
            "n_safe": sum(1 for r in used if r["truth"] == "Safe"),
            "modes": modes, "per_class": per_class,
            "ml_6class_accuracy": (sum(1 for r in ml_rows if r["ml_pred"] == r["truth"]) / len(ml_rows)) if ml_rows else None,
            "agreement": ds_agreement(records)}


# ---------------------------------------------------------------------------------------- các route (Blueprint)
ds_bp = Blueprint("ds", __name__)


@ds_bp.route("/decision")
def ds_page():
    try:
        return render_template("decision.html")
    except TemplateNotFound:
        return Response("Chưa có templates/decision.html. Các API /ds/api/... đã sẵn sàng.",
                        mimetype="text/plain; charset=utf-8")


@ds_bp.route("/ds/api/meta")
def ds_api_meta():
    return jsonify({"labels": DS_LABELS, "threshold": DS_THRESHOLD, "w_ml": DS_W_ML, "w_pm": DS_W_PM,
                    "review_lo": DS_REVIEW_LO, "review_hi": DS_REVIEW_HI, "ml_ok": DS_PIPE is not None,
                    "ml_error": DS_ML_ERROR, "detector_hash_now": DS_DETECTOR_SHA256_NOW,
                    "detector_hash_frozen": DS_DETECTOR_SHA256_FROZEN,
                    "detector_hash_match": DS_DETECTOR_SHA256_NOW == DS_DETECTOR_SHA256_FROZEN,
                    "level_ui": DS_LEVEL_UI, "sev_bs": DS_SEV_BS})


@ds_bp.route("/ds/api/bench")
def ds_api_bench():
    return jsonify(DS_BENCH)


@ds_bp.route("/ds/api/analyze", methods=["POST"])
def ds_api_analyze():
    """label_mode: 'none' (mặc định, chỉ phân tích) | 'filename' (nhãn theo tên tệp NN_<nhãn>_tên.sol) | một nhãn."""
    mode = request.form.get("label_mode", "none")
    added, duplicates, errors = [], [], []
    with DS_LOCK:
        records = ds_load_records()
        known = {r["sha256"]: r["id"] for r in records}
        for fs in request.files.getlist("files")[:50]:
            name = os.path.basename(fs.filename or "")
            if not name.lower().endswith(".sol"):
                errors.append(f"{name or '(không tên)'}: chỉ nhận tệp .sol")
                continue
            data = fs.read()
            if not data.strip():
                errors.append(f"{name}: tệp rỗng")
                continue
            if len(data) > DS_MAX_FILE_BYTES:
                errors.append(f"{name}: quá lớn (tối đa 2 MB)")
                continue
            sha = hashlib.sha256(data).hexdigest().upper()
            if sha in known:
                duplicates.append({"name": name, "id": known[sha]})
                continue
            raw = data.decode("utf-8", errors="ignore")
            try:
                res = ds_analyze_raw(raw)
            except Exception as exc:  # noqa: BLE001
                errors.append(f"{name}: lỗi phân tích ({type(exc).__name__}: {exc})")
                continue
            rid = uuid.uuid4().hex[:8]
            saved_as = f"{rid}_" + re.sub(r"[^A-Za-z0-9._-]", "_", name)
            with open(os.path.join(DS_FILES_DIR, saved_as), "wb") as fh:
                fh.write(data)
            if mode in ("filename", "auto"):
                truth, src = ds_truth_from_name(name), "tên tệp"
            elif mode in DS_LABELS:
                truth, src = mode, "chọn tay"
            else:
                truth, src = None, None
            if truth is None:
                src = None
            ml, hy = res["ml"], res["hybrid"]
            try:
                in_train = ds_norm_hash(ds_preprocess(raw)) in DS_TRAIN_HASHES
            except Exception:  # noqa: BLE001
                in_train = False
            rec = {
                "id": rid, "name": name, "saved_as": saved_as, "sha256": sha, "size": len(data),
                "lines": len(raw.splitlines()), "uploaded_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "truth": truth, "truth_source": src, "in_training": in_train,
                "pattern_vuln": res["pattern"]["vuln"], "pattern_n": res["pattern"]["n"],
                "pattern_risk": res["pattern"]["risk"], "pattern_ms": res["pattern"]["ms"],
                "ml_pred": ml["pred"] if ml else None, "ml_risk": ml["risk"] if ml else None,
                "ml_conf": ml["conf"] if ml else None, "ml_vuln": ml["vuln"] if ml else None,
                "ml_ms": ml["ms"] if ml else None,
                "hybrid_score": hy["score"] if hy else None, "hybrid_vuln": hy["vuln"] if hy else None,
                "hybrid_review": hy["review"] if hy else None, "hybrid_level": hy["level"] if hy else None,
                "hybrid_ms": hy["ms"] if hy else None,
            }
            records.append(rec)
            known[sha] = rid
            added.append(ds_decorate(rec))
        if added:
            ds_save_records(records)
    return jsonify({"added": added, "duplicates": duplicates, "errors": errors})


@ds_bp.route("/ds/api/records")
def ds_api_records():
    with DS_LOCK:
        return jsonify([ds_decorate(r) for r in ds_load_records()])


@ds_bp.route("/ds/api/record/<rid>")
def ds_api_record(rid):
    with DS_LOCK:
        rec = next((r for r in ds_load_records() if r["id"] == rid), None)
    if rec is None:
        return jsonify({"error": "không tìm thấy"}), 404
    path = os.path.join(DS_FILES_DIR, rec["saved_as"])
    if not os.path.isfile(path):
        return jsonify({"error": "tệp đã lưu không còn"}), 404
    with open(path, "rb") as fh:
        raw = fh.read().decode("utf-8", errors="ignore")
    res = ds_analyze_raw(raw)
    types = {f["type"] for f in res["pattern"]["findings"]}
    if res["ml"] and res["ml"]["vuln"] and res["ml"]["top_vuln"]:
        types.add(res["ml"]["top_vuln"]["cls"])
    return jsonify({"rec": ds_decorate(rec), "code": raw.splitlines(), "pattern": res["pattern"], "ml": res["ml"],
                    "hybrid": res["hybrid"], "hints": ds_code_hints(raw), "features": ds_extract_features(raw),
                    "guides": {t: DS_GUIDE[t] for t in types if t in DS_GUIDE}})


@ds_bp.route("/ds/api/label", methods=["POST"])
def ds_api_label():
    body = request.get_json(silent=True) or {}
    rid, label = body.get("id"), body.get("label") or None
    if label is not None and label not in DS_LABELS:
        return jsonify({"error": "nhãn không hợp lệ"}), 400
    with DS_LOCK:
        records = ds_load_records()
        for r in records:
            if r["id"] == rid:
                r["truth"], r["truth_source"] = label, ("chọn tay" if label else None)
                ds_save_records(records)
                return jsonify(ds_decorate(r))
    return jsonify({"error": "không tìm thấy"}), 404


@ds_bp.route("/ds/api/delete", methods=["POST"])
def ds_api_delete():
    rid = (request.get_json(silent=True) or {}).get("id")
    with DS_LOCK:
        records = ds_load_records()
        for r in records:
            if r["id"] == rid:
                try:
                    os.remove(os.path.join(DS_FILES_DIR, r["saved_as"]))
                except OSError:
                    pass
        keep = [r for r in records if r["id"] != rid]
        ds_save_records(keep)
    return jsonify({"ok": True, "left": len(keep)})


@ds_bp.route("/ds/api/metrics")
def ds_api_metrics():
    excl = request.args.get("exclude_train", "1") == "1"
    with DS_LOCK:
        return jsonify(ds_compute_metrics(ds_load_records(), excl))


@ds_bp.route("/ds/export.csv")
def ds_export_csv():
    cols = ["id", "name", "sha256", "uploaded_at", "truth", "truth_source", "in_training", "pattern_vuln",
            "pattern_n", "pattern_risk", "ml_pred", "ml_risk", "ml_conf", "ml_vuln", "hybrid_score",
            "hybrid_vuln", "hybrid_review", "pattern_ms", "ml_ms", "hybrid_ms"]
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(cols)
    with DS_LOCK:
        for r in ds_load_records():
            w.writerow([r.get(c) for c in cols])
    return Response("\ufeff" + buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=uploaded_eval_results.csv"})


@ds_bp.route("/ds/selftest")
def ds_selftest():
    """Đối chiếu kết quả của khối này với benchmark_results_test_benchmark_all.csv (do ml/benchmark.py tạo)."""
    bench_dir = os.path.join(DS_ROOT, "test_benchmark_all")
    ref_path = os.path.join(DS_ROOT, "benchmark_results_test_benchmark_all.csv")
    if not (os.path.isdir(bench_dir) and os.path.isfile(ref_path)):
        return jsonify({"ok": False, "message": "Thiếu thư mục test_benchmark_all hoặc benchmark_results_test_benchmark_all.csv"})
    import pandas as pd
    ref = pd.read_csv(ref_path).set_index("file")
    checked, mism = 0, []
    for name in sorted(os.listdir(bench_dir)):
        if not name.endswith(".sol") or name not in ref.index:
            continue
        with open(os.path.join(bench_dir, name), encoding="utf-8", errors="ignore") as fh:
            res = ds_analyze_raw(fh.read())
        row, diff = ref.loc[name], {}
        if bool(row["pattern_vuln"]) != res["pattern"]["vuln"]:
            diff["pattern"] = [bool(row["pattern_vuln"]), res["pattern"]["vuln"]]
        if res["ml"]:
            if row["ml_pred"] != res["ml"]["pred"]:
                diff["ml_pred"] = [row["ml_pred"], res["ml"]["pred"]]
            if bool(row["hybrid_vuln"]) != res["hybrid"]["vuln"]:
                diff["hybrid"] = [bool(row["hybrid_vuln"]), res["hybrid"]["vuln"]]
        checked += 1
        if diff:
            mism.append({"file": name, **diff})
    return jsonify({"ok": not mism, "checked": checked, "mismatches": mism[:50]})


# ===================================================== HẾT KHỐI XỬ LÝ =====================================================