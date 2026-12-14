"""Chạy Slither ổn định trên Windows: copy tệp sang thư mục ASCII, chọn solc theo pragma, đọc JSON.
Đặt cùng thư mục với ml/benchmark.py và dùng:  from slither_runner import run_slither

Lý do copy sang thư mục ASCII: đường dẫn dự án 'D:\\Đồ án\\...' có ký tự có dấu bị biến thành '?'
khi truyền cho solc, nên crytic-compile báo InvalidCompilation cho MỌI tệp.
"""
import json
import os
import re
import shutil
import subprocess
import tempfile

INSTALLED_SOLC = ["0.4.25", "0.5.17", "0.6.12", "0.7.6", "0.8.20"]   # theo `solc-select versions`
DEFAULT_SOLC = "0.8.20"

# Detector (trường "check" trong JSON của Slither) tương ứng với các lớp của đồ án
CHECKS = {
    "Reentrancy": {"reentrancy-eth", "reentrancy-no-eth", "reentrancy-benign", "reentrancy-events"},
    "Tx_Origin": {"tx-origin"},
    "Timestamp": {"timestamp"},
    "Access_Control": {"suicidal", "arbitrary-send-eth", "arbitrary-send-erc20",
                       "controlled-delegatecall", "unprotected-upgrade"},
}


def candidate_versions(code):
    """Thử solc theo phiên bản chính trong pragma trước, rồi 0.8.20 làm phương án dự phòng."""
    m = re.search(r"pragma\s+solidity\s+([^;]+);", code)
    minor = re.search(r"0\.(\d+)", m.group(1)) if m else None
    first = DEFAULT_SOLC
    if minor:
        first = next((v for v in INSTALLED_SOLC if v.startswith(f"0.{minor.group(1)}.")), DEFAULT_SOLC)
    return [first] if first == DEFAULT_SOLC else [first, DEFAULT_SOLC]


def _ascii_workdir():
    base = os.environ.get("PUBLIC")      # C:\Users\Public: luôn ASCII và ghi được trên Windows
    return tempfile.mkdtemp(prefix="sl_", dir=base if base and os.path.isdir(base) else None)


def run_slither(path, timeout=120):
    """Trả về dict:
       status  : "ok" (Slither phân tích được) hoặc "not_analyzable" (không biên dịch/không chạy được)
       flagged : True nếu có detector thuộc các lớp đồ án (chỉ có nghĩa khi status == "ok")
       labels  : các lớp bị báo, checks: tên detector đã báo, solc: phiên bản đã dùng, error: lỗi cuối cùng
    """
    with open(path, encoding="utf-8", errors="ignore") as f:
        code = f.read()
    exe = shutil.which("slither")
    if not exe:
        return {"status": "not_analyzable", "flagged": False, "labels": [], "checks": [],
                "solc": None, "error": "không thấy lệnh slither trong PATH (đã kích hoạt venv chưa?)"}

    work = _ascii_workdir()
    last_error = ""
    try:
        name = re.sub(r"[^A-Za-z0-9_.-]", "_", os.path.basename(path))
        shutil.copyfile(path, os.path.join(work, name))
        for ver in candidate_versions(code):
            env = dict(os.environ, SOLC_VERSION=ver)     # không đổi phiên bản solc toàn cục
            try:
                p = subprocess.run([exe, name, "--json", "-", "--no-fail-pedantic"], cwd=work,
                                   capture_output=True, text=True, encoding="utf-8", errors="replace",
                                   env=env, timeout=timeout)
            except subprocess.TimeoutExpired:
                last_error = f"timeout sau {timeout}s (solc {ver})"
                continue
            try:
                data = json.loads(p.stdout)
            except ValueError:
                last_error = (p.stderr or p.stdout or "")[-800:]
                continue
            if not data.get("success"):
                last_error = str(data.get("error") or p.stderr[-800:])
                continue
            checks = {d.get("check") for d in (data.get("results") or {}).get("detectors", [])}
            labels = [cls for cls, names in CHECKS.items() if checks & names]
            return {"status": "ok", "flagged": bool(labels), "labels": labels,
                    "checks": sorted(c for c in checks if c), "solc": ver, "error": ""}
        return {"status": "not_analyzable", "flagged": False, "labels": [], "checks": [],
                "solc": None, "error": last_error}
    finally:
        shutil.rmtree(work, ignore_errors=True)