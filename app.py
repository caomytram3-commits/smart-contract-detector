# -*- coding: utf-8 -*-
"""Smart Contract AI Detector - ứng dụng Flask.

Khối xử lý (Pattern, ML, Hybrid 80/20, API /ds/...) nằm trong ds_block.py.
Tệp này chỉ dựng Flask và các trang: /, /analyze, /dataset, /comparison, /decision.
Báo cáo JSON: /api/report/<rid> (thêm ?download=1 để tải về).
"""
import glob
import hashlib
import json
import os
import re
from datetime import datetime

from flask import Flask, Response, flash, jsonify, redirect, render_template, request

import ds_block as ds

app = Flask(__name__)
app.secret_key = "smart-contract-ai-detector"
app.config["MAX_CONTENT_LENGTH"] = 50 * 1024 * 1024

@app.context_processor
def inject_names():
    return {"sys_vi": "Hệ thống hỗ trợ phát hiện lỗ hổng trên hợp đồng thông minh", "sys_en": "Smart Contract AI Detector"}


ROOT = ds.DS_ROOT
UPLOAD_DIR = os.path.join(ROOT, "uploads")
RAW_DIR = os.path.join(ROOT, "dataset", "raw")
os.makedirs(UPLOAD_DIR, exist_ok=True)

SEV_ORDER = ["LOW", "MEDIUM", "HIGH", "CRITICAL"]
LEVEL_SEV = {"high": "HIGH", "mid": "MEDIUM", "low": "LOW"}
LEVEL_TEXT = {"high": "Cao", "mid": "Trung bình", "low": "Thấp"}

REPORT_VERSION = "1.0"
RID_RE = re.compile(r"^[A-Za-z0-9._-]{1,128}$")


def pct_list(counts):
    s = ds.ds_mstats(*counts)
    return [(s[k] or 0.0) * 100 for k in ("accuracy", "precision", "recall", "f1")]


SEV_SCORE = {"LOW": 25.0, "MEDIUM": 50.0, "HIGH": 75.0, "CRITICAL": 100.0}


def pattern_score(findings, risk):
    """Điểm Pattern 0-100. detector._calculate_risk có thể trả về chuỗi nên không dùng trực tiếp."""
    if isinstance(risk, (int, float)) and not isinstance(risk, bool):
        return float(risk)
    if isinstance(risk, str) and risk.strip().upper() in SEV_SCORE:
        return SEV_SCORE[risk.strip().upper()]
    sc = [SEV_SCORE.get(f.get("severity"), 0.0) for f in findings]
    return max(sc) if sc else 0.0


def build_result(raw):
    """Chuyển kết quả của ds_analyze_raw sang đúng cấu trúc mà result.html đang dùng."""
    res = ds.ds_analyze_raw(raw)
    pat, ml, hy = res["pattern"], res["ml"], res["hybrid"]
    hints = ds.ds_code_hints(raw)
    findings = pat["findings"]
    pat_types = {f.get("type") for f in findings}

    # trạng thái đối chiếu Pattern và ML
    ml_vuln = bool(ml and ml["vuln"])
    if pat["vuln"] and ml_vuln:
        status = "AGREEMENT" if (str(ml["pred"]).strip().lower() != "safe" and ml["top_vuln"] and ml["top_vuln"]["cls"] in pat_types) else "CONFLICT"
    elif pat["vuln"]:
        status = "PATTERN_ONLY"
    elif ml_vuln:
        status = "ML_ONLY"
    else:
        status = "NO_DETECTION"

    # mức nghiêm trọng: ưu tiên mức cao nhất trong dấu hiệu Pattern, nếu không có thì theo mức Hybrid
    sevs = [f.get("severity") for f in findings if f.get("severity") in SEV_ORDER]
    if sevs:
        severity = max(sevs, key=SEV_ORDER.index)
    else:
        severity = LEVEL_SEV.get(hy["level"], "LOW") if hy else "LOW"

    # bảng cảnh báo tổng hợp
    hybrid_findings = []
    for f in findings:
        item = dict(f)
        item.setdefault("line", 0)
        item["source"] = "Pattern Matching"
        item["confirmed"] = bool(ml_vuln and ml["top_vuln"] and ml["top_vuln"]["cls"] == f.get("type"))
        hybrid_findings.append(item)
    if ml_vuln and ml["top_vuln"]:
        cls = ml["top_vuln"]["cls"]
        hint_line = hints[0]["line"] if hints else 0
        hint_code = ""
        if hints:
            hint_code = raw.splitlines()[hint_line - 1].strip() if hint_line - 1 < len(raw.splitlines()) else ""
        hybrid_findings.append({
            "line": hint_line, "type": cls, "severity": "UNVERIFIED", "source": "Machine Learning",
            "confirmed": cls in pat_types,
            "detail": f"ML dự đoán nhóm {cls} với xác suất {ml['top_vuln']['p'] * 100:.1f}%. Vị trí dòng chỉ mang tính tham khảo.",
            "code_snippet": hint_code})

    if hy:
        review_reasons = list(hy["reasons"] or [])
        if pat["vuln"] and ml and str(ml["pred"]).strip().lower() == "safe":
            review_reasons.append("Nhãn ML là Safe nhưng Pattern phát hiện lỗi, nên rà soát thủ công")
        summary = (f"Điểm Hybrid {hy['score_pct']}/100 (ngưỡng {hy['threshold_pct']:.0f}), "
                   f"tính bằng {ds.DS_W_ML:.0%} điểm ML cộng {ds.DS_W_PM:.0%} Pattern. "
                   + ("; ".join(review_reasons) + "." if review_reasons else "Không có lý do cần rà soát thêm."))
        hybrid_score, level = hy["score"] * 100, hy["level"]
        threshold = float(hy["threshold_pct"])
    else:
        summary = "Mô hình ML chưa khả dụng nên chỉ có kết quả Pattern Matching."
        hybrid_score, level = pattern_score(findings, pat["risk"]), ("high" if pat["vuln"] else "low")
        review_reasons = []
        threshold = 50.0

    ml_result = {"available": ml is not None,
                 "prediction": ml["pred"] if ml else "—",
                 "confidence_str": f"{ml['conf'] * 100:.1f}%" if ml else "—",
                 "probabilities": {x["cls"]: x["p"] * 100 for x in ml["probs"]} if ml else {}}

    pm_label = "Safe"
    if findings:
        pm_label = max(findings, key=lambda f: SEV_ORDER.index(f.get("severity")) if f.get("severity") in SEV_ORDER else 0).get("type", "Unknown")

    result = {
        "status": status, "severity": severity, "summary": summary,
        "hybrid_score": hybrid_score, "risk_level": LEVEL_TEXT.get(level, level),
        "pattern_result": {"count": pat["n"], "findings": findings},
        "pattern_risk": round(pattern_score(findings, pat["risk"]), 2),
        "ml_result": ml_result, "ml_risk": round(ml["risk"] * 100, 2) if ml else 0,
        "pm_label": pm_label, "hybrid_findings": hybrid_findings,
        "weights": {"ml": ds.DS_W_ML, "pattern": ds.DS_W_PM},
        "pattern_flag": 100 if pat["vuln"] else 0,
        # các trường dùng cho báo cáo JSON
        "threshold": threshold,
        "review_reasons": review_reasons,
        "needs_review": bool(review_reasons),
        "ml_top_vuln": ml["top_vuln"] if ml else None,
    }
    feats = ds.ds_extract_features(raw)
    top_features = [(x["term"], x["weight"]) for x in feats.get("tfidf_top", [])]
    return result, top_features


# ---------------------------------------------------------------- báo cáo JSON
def load_source(rid):
    """Tìm mã nguồn theo mã báo cáo: ưu tiên bản ghi uploaded_eval, sau đó tệp tải lên ở /analyze.

    Trả về (tên tệp, mã nguồn) hoặc None.
    """
    if not RID_RE.match(rid or ""):
        return None
    rec = next((r for r in ds.ds_load_records() if r["id"] == rid), None)
    if rec is not None:
        path = os.path.join(ds.DS_FILES_DIR, rec["saved_as"])
        if os.path.isfile(path):
            with open(path, "rb") as fh:
                return rec["name"], fh.read().decode("utf-8", errors="ignore")
    # 1) tệp có tiền tố mã (lưu bởi /analyze phiên bản mới)
    matches = sorted(glob.glob(os.path.join(UPLOAD_DIR, rid + "_*")))
    if matches:
        path = matches[0]
        with open(path, "rb") as fh:
            name = os.path.basename(path)[len(rid) + 1:]
            return name, fh.read().decode("utf-8", errors="ignore")
    # 2) tệp cũ không có tiền tố: mã được tính từ nội dung nên băm từng tệp để đối chiếu
    for path in sorted(glob.glob(os.path.join(UPLOAD_DIR, "*.sol"))):
        try:
            with open(path, "rb") as fh:
                data = fh.read()
        except OSError:
            continue
        if hashlib.sha256(data).hexdigest()[:12] == rid:
            return os.path.basename(path), data.decode("utf-8", errors="ignore")
    # 3) mã chính là tên tệp (ví dụ /api/report/OriginAdminRegistry.sol)
    cand = os.path.join(UPLOAD_DIR, os.path.basename(rid))
    if os.path.isfile(cand):
        with open(cand, "rb") as fh:
            return os.path.basename(cand), fh.read().decode("utf-8", errors="ignore")
    return None


def build_report(name, raw, result, top_features):
    """Dựng báo cáo JSON đầy đủ từ kết quả của build_result."""
    ml = result["ml_result"]
    top = result.get("ml_top_vuln") or {}
    return {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "file": {
            "name": name,
            "sha256": hashlib.sha256(raw.encode("utf-8")).hexdigest(),
            "lines": len(raw.splitlines()),
        },
        "verdict": {
            "status": result["status"],
            "hybrid_score": round(result["hybrid_score"], 2),
            "risk_level": result["risk_level"],
            "max_pattern_severity": result["severity"],
            "threshold": result["threshold"],
            "needs_review": result["needs_review"],
            "review_reasons": result["review_reasons"],
            "summary": result["summary"],
        },
        "method": {
            "weights": result["weights"],
            "formula": "hybrid = w_ml * ml_score + w_pattern * pattern_flag",
            "pattern_flag_rule": "100 nếu Pattern có ít nhất một dấu hiệu, 0 nếu không",
            "review_band_ml": [35, 65],
        },
        "ml": {
            "available": ml["available"],
            "score": result["ml_risk"],
            "label": ml["prediction"],
            "confidence": ml["confidence_str"],
            "top_vuln_class": top.get("cls"),
            "top_vuln_probability": top.get("p"),
            "class_probabilities": ml["probabilities"],
            "top_features": [{"token": t, "weight": w} for t, w in top_features],
        },
        "pattern": {
            "flag": result["pattern_flag"],
            "risk_score": result["pattern_risk"],
            "label": result["pm_label"],
            "count": result["pattern_result"]["count"],
            "findings": result["pattern_result"]["findings"],
        },
        "combined_findings": result["hybrid_findings"],
        "disclaimer": "Kết quả chỉ hỗ trợ rà soát, không thay thế việc xác minh thủ công.",
    }


@app.route("/api/report")
def api_report_all():
    """Báo cáo JSON tổng hợp: cấu hình, chỉ số trên các tệp tải lên, benchmark. Thêm ?download=1 để tải về."""
    recs = ds.ds_load_records()
    report = {
        "report_version": REPORT_VERSION,
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "config": {"threshold": ds.DS_THRESHOLD,
                   "weights": {"ml": ds.DS_W_ML, "pattern": ds.DS_W_PM},
                   "review_band_ml": [ds.DS_REVIEW_LO, ds.DS_REVIEW_HI]},
        "uploaded": {"count": len(recs),
                     "metrics_excluding_training_overlap": ds.ds_compute_metrics(recs, True),
                     "files": [ds.ds_decorate(r) for r in recs]},
        "benchmark": ds.DS_BENCH,
        "disclaimer": "Kết quả chỉ hỗ trợ rà soát, không thay thế việc xác minh thủ công.",
    }
    headers = {}
    if request.args.get("download"):
        headers["Content-Disposition"] = 'attachment; filename="report_tong_hop.json"'
    return Response(json.dumps(report, ensure_ascii=False, indent=2, default=str),
                    mimetype="application/json", headers=headers)


@app.route("/api/report/<rid>")
def api_report(rid):
    """Báo cáo JSON. Thêm ?download=1 để trình duyệt tải tệp về."""
    src = load_source(rid)
    if src is None:
        return jsonify(error="Không tìm thấy báo cáo cho mã này. Hãy tải tệp lên và phân tích lại."), 404
    name, raw = src
    try:
        result, top_features = build_result(raw)
        report = build_report(name, raw, result, top_features)
    except Exception as exc:  # noqa: BLE001
        return jsonify(error=f"Lỗi tạo báo cáo: {type(exc).__name__}: {exc}"), 500
    body = json.dumps(report, ensure_ascii=False, indent=2, default=str)
    headers = {}
    if request.args.get("download"):
        base = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.splitext(name)[0]) or rid
        headers["Content-Disposition"] = f'attachment; filename="report_{base}.json"'
    return Response(body, mimetype="application/json", headers=headers)


# ---------------------------------------------------------------- báo cáo tổng hợp dạng dễ đọc (HTML / in PDF)
METHOD_COLOR = {"Pattern": "#6c757d", "ML": "#0d6efd", "Hybrid": "#198754", "Slither": "#fd7e14"}


@app.template_filter("pc")
def _f_pc(v):
    return "—" if v is None else f"{v * 100:.1f}%"


@app.template_filter("dec")
def _f_dec(v, d=2):
    return "—" if v is None else f"{v:.{d}f}"


def _extra(c):
    """Từ [TP, FP, FN, TN] tính thêm Specificity, FNR, Balanced accuracy."""
    s = ds.ds_mstats(*c)
    tp, fp, fn, tn = c
    spec = tn / (tn + fp) if (tn + fp) else None
    s["spec"] = spec
    s["fnr"] = fn / (tp + fn) if (tp + fn) else None
    s["bacc"] = (s["recall"] + spec) / 2 if s["recall"] is not None and spec is not None else None
    return s


def _fmt(v, kind):
    if v is None:
        return "—"
    return f"{v * 100:.1f}%" if kind == "pc" else f"{v:.2f}"


def summary_context():
    recs = ds.ds_load_records()
    ev = ds.ds_compute_metrics(recs, True)
    ag = ev["agreement"]
    up = {"n": len(recs), "n_labelled": ev["n_labelled"], "n_used": ev["n_used"],
          "n_excl": ev["n_excluded_train"], "ag": ag, "metric_rows": None, "flag_rows": None,
          "files": [ds.ds_decorate(r) for r in recs], "n_in_train": sum(1 for r in recs if r.get("in_training"))}
    if ev["n_used"]:
        up["metric_rows"] = [dict(_extra([s["tp"], s["fp"], s["fn"], s["tn"]]), name=k, ms=s["mean_ms"])
                             for k, s in ev["modes"].items()]
        up["n_vuln"], up["n_safe"] = ev["n_vuln"], ev["n_safe"]
    else:
        fl = ag["flagged"]
        ml_s = [r["ml_risk"] * 100 for r in recs if r.get("ml_risk") is not None]
        hy_s = [r["hybrid_score"] * 100 for r in recs if r.get("hybrid_score") is not None]
        pat_sum = sum(int(r.get("pattern_n") or 0) for r in recs)
        review = sum(1 for r in recs if r.get("hybrid_review"))
        mean = lambda a: (sum(a) / len(a)) if a else None  # noqa: E731
        up["flag_rows"] = [
            {"name": "Pattern", "c": fl["Pattern"], "avg": None, "max": None, "extra": f"{pat_sum} dấu hiệu",
             "ms": ev["modes"]["Pattern"]["mean_ms"]},
            {"name": "ML", "c": fl["ML"], "avg": mean(ml_s), "max": max(ml_s) if ml_s else None, "extra": "—",
             "ms": ev["modes"]["ML"]["mean_ms"]},
            {"name": "Hybrid", "c": fl["Hybrid"], "avg": mean(hy_s), "max": max(hy_s) if hy_s else None,
             "extra": f"{review} tệp nên rà soát", "ms": ev["modes"]["Hybrid"]["mean_ms"]}]

    bench = ds.DS_BENCH
    tm = bench["timing_ms"]
    sets = [{"key": k, "title": v["title"],
             "rows": [dict(_extra(c), name=m, ms=tm.get(m)) for m, c in v["modes"].items()]}
            for k, v in bench["binary"].items()]

    # So sánh với Slither theo nhiều tiêu chí
    slither = None
    sl = bench["binary"].get("SlitherAll")
    if sl and "Slither" in sl["modes"]:
        names = [k for k in ("Pattern", "ML", "Hybrid", "Slither") if k in sl["modes"]]
        R = {k: dict(_extra(sl["modes"][k]), ms=tm.get(k)) for k in names}
        n_sl = sum(sl["modes"]["Slither"])
        allm = bench["binary"].get("All", {}).get("modes", {})
        n_all = sum(allm["Pattern"]) if "Pattern" in allm else bench["data"]["benchmark_total"]
        crit = [("Accuracy", "accuracy", 1, "pc"), ("Precision", "precision", 1, "pc"),
                ("Recall (không bỏ sót)", "recall", 1, "pc"), ("F1", "f1", 1, "pc"),
                ("Specificity (không báo nhầm)", "spec", 1, "pc"), ("FPR (báo nhầm)", "fpr", -1, "pc"),
                ("FNR (bỏ sót)", "fnr", -1, "pc"), ("Thời gian ms/tệp", "ms", -1, "ms")]
        rows = []
        for lab, key, d, kind in crit:
            vals = [R[k][key] for k in names if R[k][key] is not None]
            best = (max(vals) if d > 0 else min(vals)) if vals else None
            rows.append({"label": lab, "cells": [{"v": _fmt(R[k][key], kind),
                                                  "best": R[k][key] is not None and R[k][key] == best} for k in names]})
        slither = {"names": names, "rows": rows, "n_sl": n_sl, "n_all": n_all, "title": sl["title"],
                   "cover": [f"{n_sl}/{n_all} ({n_sl / n_all * 100:.1f}%), cần biên dịch được" if k == "Slither"
                             else f"{n_all}/{n_all} (100%), không cần biên dịch" for k in names]}

    # Ma trận nhầm lẫn 6 lớp
    m6 = bench["ml_6class"]
    L, C = m6["labels"], m6["confusion"]
    mx = max(max(r) for r in C) or 1
    tot, ok = sum(sum(r) for r in C), sum(C[i][i] for i in range(len(C)))
    off = sorted(({"t": L[i], "p": L[j], "v": v} for i, r in enumerate(C) for j, v in enumerate(r) if i != j and v),
                 key=lambda x: -x["v"])
    si = L.index("Safe") if "Safe" in L else None
    matrix = {"labels": L, "tot": tot, "ok": ok, "acc": m6["accuracy"], "f1": m6["macro_f1"], "off": off[:3],
              "false_alarm": sum(v for j, v in enumerate(C[si]) if j != si) if si is not None else None,
              "missed": sum(C[i][si] for i in range(len(C)) if i != si) if si is not None else None,
              "rows": [[{"v": v, "style": "background:rgba(%s,%.2f)" % ("25,135,84" if i == j else "220,53,69",
                                                                    (0.12 + 0.7 * v / mx) if v else 0)}
                        for j, v in enumerate(r)] for i, r in enumerate(C)]}
    d = bench["data"]
    data = dict(d, train_split={k: d["train_classes"][k] - d["test_classes"].get(k, 0) for k in d["train_classes"]})
    return {"generated": datetime.now().strftime("%d/%m/%Y %H:%M"), "colors": METHOD_COLOR, "up": up,
            "sets": sets, "slither": slither, "matrix": matrix, "data": data,
            "cfg": {"threshold": ds.DS_THRESHOLD, "w_ml": ds.DS_W_ML, "w_pm": ds.DS_W_PM,
                    "lo": ds.DS_REVIEW_LO, "hi": ds.DS_REVIEW_HI}}


@app.route("/report-summary")
def report_summary():
    """Báo cáo tổng hợp dễ đọc. Mở trên trình duyệt để xem/In PDF; thêm ?download=1 để tải tệp HTML tự chứa."""
    html = render_template("report_summary.html", **summary_context())
    if request.args.get("download"):
        return Response(html, mimetype="text/html",
                        headers={"Content-Disposition": 'attachment; filename="bao_cao_tong_hop.html"'})
    return html


LABEL_BS = {"Safe": "success", "Reentrancy": "danger", "Access_Control": "warning",
            "Timestamp": "info", "Tx_Origin": "primary", "Unchecked_External_Call": "secondary"}


def raw_counts():
    """Đếm tệp .sol trong dataset/raw theo thư mục lớp (không phân biệt hoa thường)."""
    names = {l.lower(): l for l in ds.DS_LABELS}
    out = {}
    if os.path.isdir(RAW_DIR):
        for base, _, files in os.walk(RAW_DIR):
            n = sum(1 for x in files if x.lower().endswith(".sol"))
            if n:
                top = os.path.relpath(base, RAW_DIR).replace("\\", "/").split("/")[0]
                key = names.get(top.lower(), top)
                out[key] = out.get(key, 0) + n
    return out


def dataset_stats():
    st = {"total": 0, "per_class": {}, "rows": [], "error": None}
    try:
        import pandas as pd
        df = pd.read_csv(ds.DS_DATASET_PATH)
        st["total"] = int(len(df))
        st["per_class"] = {str(k): int(v) for k, v in df["label"].value_counts().items()}
        files = df["file"].astype(str).tolist() if "file" in df.columns else [f"mẫu {i + 1}" for i in range(len(df))]
        st["rows"] = [{"file": f, "label": str(l)} for f, l in zip(files, df["label"])]
    except Exception as exc:  # noqa: BLE001
        st["error"] = f"{type(exc).__name__}: {exc}"
    return st


def live_context():
    """Mọi con số hiển thị ở trang Tổng quan và Kho dữ liệu đều lấy từ đây (tính lại mỗi lần mở trang)."""
    st, raw, recs = dataset_stats(), raw_counts(), ds.ds_load_records()
    ev = ds.ds_compute_metrics(recs, True)
    up = {}
    for r in recs:
        if r.get("truth"):
            up[r["truth"]] = up.get(r["truth"], 0) + 1
    rows = [{"label": l, "train": st["per_class"].get(l, 0), "raw": raw.get(l, 0), "uploaded": up.get(l, 0),
             "pct": round(st["per_class"].get(l, 0) * 100 / st["total"], 1) if st["total"] else 0,
             "bs": LABEL_BS[l]} for l in ds.DS_LABELS]
    return {"stats": st, "class_rows": rows, "ev": ev, "labels": ds.DS_LABELS, "label_bs": LABEL_BS,
            "raw_total": sum(raw.values()), "ml_ok": ds.DS_PIPE is not None,
            "hybrid_acc": ev["modes"]["Hybrid"]["accuracy"],
            "vuln_groups": sum(1 for l, n in st["per_class"].items() if l != "Safe" and n > 0),
            "records": [ds.ds_decorate(r) for r in reversed(recs)]}


@app.route("/")
def index():
    return render_template("index.html", **live_context())


@app.route("/analyze", methods=["POST"])
def analyze():
    f = request.files.get("file")
    if not f or not f.filename:
        flash("Hãy chọn một tệp .sol.", "warning")
        return redirect("/")
    name = os.path.basename(f.filename)
    if not name.lower().endswith(".sol"):
        flash("Chỉ nhận tệp .sol.", "danger")
        return redirect("/")
    data = f.read()
    if not data.strip() or len(data) > ds.DS_MAX_FILE_BYTES:
        flash("Tệp rỗng hoặc quá lớn (tối đa 2 MB).", "danger")
        return redirect("/")
    safe = re.sub(r"[^A-Za-z0-9._-]", "_", name)
    # mã báo cáo = 12 ký tự đầu của SHA-256 nội dung; tệp lưu dạng <mã>_<tên> để route JSON tìm lại được
    rid = hashlib.sha256(data).hexdigest()[:12]
    with open(os.path.join(UPLOAD_DIR, f"{rid}_{safe}"), "wb") as fh:
        fh.write(data)
    raw = data.decode("utf-8", errors="ignore")
    try:
        result, top_features = build_result(raw)
    except Exception as exc:  # noqa: BLE001
        return render_template("result.html", filename=name, error=f"Lỗi phân tích: {type(exc).__name__}: {exc}")
    return render_template("result.html", filename=name, result=result, top_features=top_features,
                           source_code=raw, error=None, report_id=rid)


@app.route("/report/<rid>")
def report(rid):
    """Báo cáo chi tiết của một tệp đã tải lên qua giao diện Tổng quan hoặc Hỗ trợ quyết định."""
    rec = next((r for r in ds.ds_load_records() if r["id"] == rid), None)
    if rec is None:
        return render_template("result.html", filename=rid, error="Không tìm thấy tệp này trong uploaded_eval."), 404
    path = os.path.join(ds.DS_FILES_DIR, rec["saved_as"])
    if not os.path.isfile(path):
        return render_template("result.html", filename=rec["name"], error="Tệp đã lưu không còn."), 404
    with open(path, "rb") as fh:
        raw = fh.read().decode("utf-8", errors="ignore")
    try:
        result, top_features = build_result(raw)
    except Exception as exc:  # noqa: BLE001
        return render_template("result.html", filename=rec["name"], error=f"Lỗi phân tích: {type(exc).__name__}: {exc}")
    return render_template("result.html", filename=rec["name"], result=result, top_features=top_features,
                           source_code=raw, error=None, report_id=rid)


@app.route("/dataset")
def dataset():
    return render_template("dataset.html", **live_context())


@app.route("/comparison")
def comparison():
    allset = ds.DS_BENCH["binary"]["All"]["modes"]
    sl = ds.DS_BENCH["binary"]["SlitherAll"]["modes"]
    metrics = {"pattern": pct_list(allset["Pattern"]), "ml": pct_list(allset["ML"]),
               "hybrid": pct_list(allset["Hybrid"])}
    slither = {"n_ok": sum(sl["Slither"]), "n_total": ds.DS_BENCH["data"]["benchmark_total"],
               "pattern": pct_list(sl["Pattern"]), "ml": pct_list(sl["ML"]), "slither": pct_list(sl["Slither"])}
    return render_template("comparison.html", metrics=metrics, slither=slither)


# /decision và các API /ds/... do blueprint trong ds_block.py cung cấp
app.register_blueprint(ds.ds_bp)

if __name__ == "__main__":
    app.run(debug=True)