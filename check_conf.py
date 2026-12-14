# check_conf.py
import sys, os, glob

ROOT = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(ROOT, "ml"))   # để pickle tìm được module 'features'

import joblib
import numpy as np
import features  # noqa: F401  (chỉ cần import được)

pipe = joblib.load(os.path.join(ROOT, "models", "pipeline.pkl"))
clf = pipe.steps[-1][1] if hasattr(pipe, "steps") else pipe
print("Bước trong pipeline:", [n for n, _ in pipe.steps] if hasattr(pipe, "steps") else type(pipe))
print("Các lớp:", list(clf.classes_))

files = sorted(glob.glob(os.path.join(ROOT, "test_benchmark", "**", "*.sol"), recursive=True))[:5]
print("Số tệp mẫu:", len(files))

for f in files:
    src = open(f, encoding="utf-8", errors="ignore").read()
    proba = pipe.predict_proba([src])[0]
    print(os.path.basename(f), dict(zip(clf.classes_, proba.round(3))), "| max =", proba.max().round(3))