"""
Chẩn đoán vì sao Slither lỗi. Chạy từ thư mục gốc dự án:  python ml/slither_diag.py
Script thử 3 cách gọi Slither trên 4 file đại diện và in ra lỗi thật.
"""
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
BENCH = os.path.join(ROOT, "test_benchmark")
SOLC = {"0.4": "0.4.25", "0.5": "0.5.17", "0.6": "0.6.12", "0.7": "0.7.6", "0.8": "0.8.20"}
FILES = ["05_access_control_unprotected0.sol",   # SmartBugs, tự chứa, pragma 0.4.x
         "08_reentrancy_simple_dao.sol",         # SmartBugs, tự chứa
         "21_safe_realistic_safe_2.sol",         # viết tay
         "32_safe_IERC20.sol"]                   # OpenZeppelin, có import tương đối
ASCII_DIR = "C:\\sl_test" if os.name == "nt" else tempfile.mkdtemp()


def solc_for(code):
    m = re.search(r"pragma\s+solidity\s+[^;]*?(0\.\d+)\.\d+", code)
    return SOLC.get(m.group(1)) if m else None


def tail(text, n=6):
    lines = [l for l in (text or "").strip().splitlines() if l.strip()]
    return "\n      ".join(l[:160] for l in lines[-n:]) or "(trống)"


def run(label, cwd, target, env):
    out = os.path.join(cwd, "_diag.json")
    if os.path.exists(out):
        os.remove(out)
    try:
        p = subprocess.run(["slither", target, "--json", "_diag.json"], cwd=cwd, env=env,
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=120)
    except Exception as e:
        print(f"   [{label}] NGOAI LE: {type(e).__name__}: {e}")
        return
    ok = os.path.exists(out)
    n = ""
    if ok:
        try:
            d = json.load(open(out, encoding="utf-8"))
            n = f", {len(d.get('results', {}).get('detectors', []))} phát hiện, success={d.get('success')}"
        except Exception as e:
            n = f", đọc JSON lỗi: {e}"
    print(f"   [{label}] returncode={p.returncode}, file JSON {'CÓ' if ok else 'KHÔNG CÓ'}{n}")
    if not ok:
        print("      stderr cuối:\n      " + tail(p.stderr))


print("slither tại:", shutil.which("slither"), "| solc-select tại:", shutil.which("solc-select"))
for cmd in (["slither", "--version"], ["solc-select", "versions"]):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace")
        print(" ", " ".join(cmd), "->", tail(r.stdout or r.stderr, 8))
    except Exception as e:
        print(" ", " ".join(cmd), "-> LỖI:", e)

os.makedirs(ASCII_DIR, exist_ok=True)
for f in FILES:
    path = os.path.join(BENCH, f)
    if not os.path.exists(path):
        print(f"\n== {f}: KHÔNG TỒN TẠI"); continue
    code = open(path, encoding="utf-8", errors="ignore").read()
    ver = solc_for(code)
    print(f"\n== {f} | pragma -> solc {ver}")
    if ver is None:
        print("   không đọc được pragma"); continue
    env = dict(os.environ, SOLC_VERSION=ver)
    run("A: đường dẫn tương đối, chạy từ thư mục gốc", ROOT, os.path.relpath(path, ROOT), env)
    run("B: đường dẫn tuyệt đối, chạy từ thư mục gốc", ROOT, path, env)
    shutil.copy(path, os.path.join(ASCII_DIR, f))
    run(f"C: sao chép sang {ASCII_DIR}", ASCII_DIR, f, env)