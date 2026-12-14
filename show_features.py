import sys, joblib
sys.stdout.reconfigure(encoding="utf-8")
sys.path[:0] = [".", "ml"]
pipe = joblib.load("models/pipeline.pkl")
code = open(sys.argv[1], encoding="utf-8", errors="ignore").read()
union = pipe.named_steps["features"]
parts = dict(union.transformer_list)
tfidf, kw = parts["tfidf"], parts["kw"]
row = tfidf.transform([code]).tocoo()
names = tfidf.get_feature_names_out()
print("Kich thuoc vector:", union.transform([code]).shape)
for i, v in sorted(zip(row.col, row.data), key=lambda x: -x[1])[:10]:
    print(f"{names[i]:30s} {v:.4f}")
print("KeywordCounts [tx.origin, time, call, owner]:", kw.transform([code]))
