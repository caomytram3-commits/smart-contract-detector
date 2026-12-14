# add_safe.py -- chay tu thu muc goc du an.
#   Che do Safe (mac dinh, moi file trong thu muc deu nhan Safe):
#       python add_safe.py dataset\raw\safe_with_call
#   Che do tu nhan dien nhan theo ten file (nhu script cu, an toan hon):
#       python add_safe.py test_benchmark_synth --auto
#   Them --dry de chi xem truoc, khong ghi gi.
import glob
import hashlib
import os
import re
import shutil
import sys

import pandas as pd

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, ROOT)
sys.path.insert(1, os.path.join(ROOT, "ml"))
try:
    from ml.preprocess import preprocess_code
except ModuleNotFoundError:
    from preprocess import preprocess_code

DATASET = os.path.join(ROOT, "dataset", "processed", "dataset.csv")
BACKUP = os.path.join(ROOT, "dataset", "processed", "dataset_before_safe.csv")
ARGS = [a for a in sys.argv[1:] if not a.startswith("--")]
AUTO = "--auto" in sys.argv
DRY = "--dry" in sys.argv
FOLDER = ARGS[0] if ARGS else os.path.join("dataset", "raw", "safe_with_call")
CALL = re.compile(r"\.call|\.send\(|\.transfer\(|\.delegatecall|\.callcode")
KEYS = [("tx_origin", "Tx_Origin"), ("timestamp", "Timestamp"),
        ("unchecked_external_call", "Unchecked_External_Call"),
        ("reentrancy", "Reentrancy"), ("access_control", "Access_Control"),
        ("safe", "Safe")]


def strip_comments(s):
    return re.sub(r"//[^\n]*|/\*.*?\*/", "", str(s), flags=re.S)


def h_norm(s):
    s = re.sub(r"\s+", "", strip_comments(s))
    return hashlib.md5(s.encode("utf-8", "ignore")).hexdigest()


def label_of(name):
    if not AUTO:
        return "Safe"
    low = name.lower()
    found = {lab for kw, lab in KEYS if kw in low}
    return found.pop() if len(found) == 1 else None


ds = pd.read_csv(DATASET)
n_before = len(ds)
have = {h_norm(c) for c in ds["code"].astype(str)}
paths = sorted(glob.glob(os.path.join(FOLDER, "**", "*.sol"), recursive=True))
if not paths:
    raise SystemExit(f"Khong thay file .sol trong {FOLDER}")

rows, dup, unknown, nocall = [], [], [], []
for p in paths:
    name = os.path.basename(p)
    label = label_of(name)
    if label is None:
        unknown.append(name)
        continue
    with open(p, encoding="utf-8", errors="ignore") as fh:
        code = preprocess_code(fh.read())
    h = h_norm(code)
    if not code.strip() or h in have:
        dup.append(name)
        continue
    have.add(h)
    rows.append({"code": code, "label": label, "file": name})
    if label == "Safe" and not CALL.search(code):
        nocall.append(name)

print(f"[*] Tim thay {len(paths)} file | se them {len(rows)} | trung/rong {len(dup)} "
      f"| khong nhan dien duoc nhan {len(unknown)}")
if rows:
    print("[*] Them theo nhan:")
    print(pd.DataFrame(rows)["label"].value_counts().to_string())
if dup:
    print("[!] Bo qua vi trung hoac rong:", dup)
if unknown:
    print("[!] Ten file khong ro nhan (bo qua):", unknown)
if nocall:
    print("[!] File Safe moi KHONG co call/send/transfer:", nocall)

if DRY:
    print("[*] --dry: chua ghi gi ca.")
    raise SystemExit
if rows:
    if not os.path.exists(BACKUP):
        shutil.copy(DATASET, BACKUP)
        print("[*] Da sao luu:", BACKUP)
    ds = pd.concat([ds, pd.DataFrame(rows)], ignore_index=True)
    ds.to_csv(DATASET, index=False, encoding="utf-8-sig")
safe = ds[ds["label"] == "Safe"]
n_call = int(safe["code"].astype(str).str.contains(CALL).sum())
print(f"[*] Tong mau: {n_before} -> {len(ds)}")
print(f"[*] Safe: {len(safe)} mau, co call/send/transfer: {n_call} ({n_call / len(safe):.1%})")
print("[+] Buoc tiep theo: python makeclean.py")