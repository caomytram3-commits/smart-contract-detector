"""localization.py - Đo độ chính xác ĐỊNH VỊ DÒNG LỖI trên SmartBugs Curated.

Chạy (tại thư mục gốc dự án, đã kích hoạt venv):   python localization.py
Cần có smartbugs-curated/vulnerabilities.json (nếu thiếu, tải về từ
https://raw.githubusercontent.com/smartbugs/smartbugs-curated/main/vulnerabilities.json)
Ghi ra: localization_results.csv (từng hợp đồng) và in bảng tổng hợp.

So sánh dòng Pattern/Hybrid báo với dòng lỗi thật do SmartBugs ghi, cho 3 loại có trong cả hai bên:
reentrancy, access_control (gồm tx.origin), time_manipulation (= Timestamp).
"""
import json
import os
import re
import sys

import pandas as pd

from app import analyze_code
from ml.preprocess import preprocess_code

SB_DIR = "smartbugs-curated"
SB_JSON = os.path.join(SB_DIR, "vulnerabilities.json")
TRAIN_CSV = os.path.join("dataset", "processed", "dataset.csv")
CATEGORY = {"reentrancy": "Reentrancy", "access_control": "Access_Control", "time_manipulation": "Timestamp"}
TOLERANCES = (0, 2)    # cho phép lệch 0 dòng và lệch tối đa 2 dòng


def finding_class(f):
    t = re.sub(r"[^a-z0-9]", "", str(f.get("type", "")).lower())
    if t.startswith("reentrancy"):
        return "Reentrancy"
    if t.startswith(("accesscontrol", "txorigin")):    # SmartBugs xếp tx.origin vào access_control
        return "Access_Control"
    if t.startswith("timestamp"):
        return "Timestamp"
    return None


def finding_line(f):
    for key in ("line", "line_number", "lineno", "line_no"):
        if key in f:
            try:
                return int(f[key])
            except (TypeError, ValueError):
                pass
    return None


def lines_of(findings, cls):
    return sorted({finding_line(f) for f in findings if finding_class(f) == cls and finding_line(f) is not None})


def match(a_lines, b_lines, tol):
    """Số dòng trong a có một dòng trong b lệch không quá tol."""
    return sum(any(abs(x - y) <= tol for y in b_lines) for x in a_lines)


def main():
    if not os.path.exists(SB_JSON):
        sys.exit(f"Không thấy {SB_JSON}. Xem hướng dẫn tải ở đầu file.")
    with open(SB_JSON, encoding="utf-8") as f:
        entries = json.load(f)
    train_set = set()
    if os.path.exists(TRAIN_CSV):
        train_set = set(pd.read_csv(TRAIN_CSV)["code"].dropna().astype(str))

    rows, seen_keys, any_line = [], set(), False
    for e in entries:
        cats = [v["category"] for v in e["vulnerabilities"] if v["category"] in CATEGORY]
        if not cats:
            continue
        category = CATEGORY[cats[0]]
        gt = sorted({l for v in e["vulnerabilities"] if v["category"] == cats[0] for l in v["lines"]})
        path = os.path.join(SB_DIR, e["path"])
        if not os.path.exists(path):
            print(f"[!] Không thấy {path}, bỏ qua")
            continue
        with open(path, encoding="utf-8", errors="ignore") as f:
            code = f.read()
        r = analyze_code(code)
        
        # Hỗ trợ linh hoạt các khóa trả về từ hàm analyze_code (ml_pred, ml_label, pred,...)
        ml_pred_val = r.get("ml_pred", r.get("ml_label", r.get("pred", "Unknown")))
        
        for f_ in r.get("pattern_findings", []):
            seen_keys.update(f_.keys())
            any_line = any_line or finding_line(f_) is not None
            
        rows.append({
            "path": e["path"], "category": category, "gt": gt,
            "in_train": preprocess_code(code) in train_set, "ml_pred": ml_pred_val,
            "pattern": lines_of(r.get("pattern_findings", []), category),
            "hybrid": lines_of(r.get("hybrid_findings", []), category),
        })

    if rows and not any_line:
        sys.exit("Không tìm thấy số dòng trong các phát hiện của PatternDetector. "
                 f"Các khóa có trong một phát hiện: {sorted(seen_keys)}. Sửa hàm finding_line() cho khớp.")

    out = []
    for subset, pick in (("Tất cả", lambda x: True), ("Chưa nằm trong tập huấn luyện", lambda x: not x["in_train"])):
        for mode in ("pattern", "hybrid"):
            for cat in list(CATEGORY.values()) + ["Tổng"]:
                grp = [x for x in rows if pick(x) and (cat == "Tổng" or x["category"] == cat)]
                if not grp:
                    continue
                for tol in TOLERANCES:
                    mg = sum(match(x["gt"], x[mode], tol) for x in grp)
                    gt_n = sum(len(x["gt"]) for x in grp)
                    mf = sum(match(x[mode], x["gt"], tol) for x in grp)
                    fo_n = sum(len(x[mode]) for x in grp)
                    hit = sum(match(x["gt"], x[mode], tol) > 0 for x in grp)
                    out.append({"Tập": subset, "Phương pháp": mode.capitalize(), "Loại": cat, "Lệch ≤": tol,
                                "Số hợp đồng": len(grp), "Tỷ lệ tìm ra ≥1 dòng lỗi": f"{hit / len(grp):.0%}",
                                "Recall dòng": f"{mg / gt_n:.0%}" if gt_n else "-",
                                "Precision dòng": f"{mf / fo_n:.0%}" if fo_n else "-"})
    print(pd.DataFrame(out).to_string(index=False))

    pd.DataFrame([{**x, "gt": ";".join(map(str, x["gt"])), "pattern": ";".join(map(str, x["pattern"])),
                    "hybrid": ";".join(map(str, x["hybrid"]))} for x in rows]) \
        .to_csv("localization_results.csv", index=False, encoding="utf-8")
    print(f"\nĐã ghi localization_results.csv ({len(rows)} hợp đồng).")
    print("Hybrid chỉ giữ phát hiện cùng loại với nhãn ML, nên nếu ML đoán sai loại thì Hybrid có thể mất dòng đúng.")


if __name__ == "__main__":
    main()