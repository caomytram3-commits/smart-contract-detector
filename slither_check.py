import pandas as pd
d = pd.read_csv("benchmark_results_test_benchmark_all.csv", encoding="utf-8-sig")
print(d["slither_status"].value_counts())
print(d.loc[d["slither_status"] != "ok", "slither_note"].value_counts().head(8))
ok = d[d["slither_status"] == "ok"].copy()
y = (ok["truth"].str.lower() != "safe").astype(int)
def m(pred, name):
    tp=int(((pred==1)&(y==1)).sum()); fp=int(((pred==1)&(y==0)).sum())
    fn=int(((pred==0)&(y==1)).sum()); tn=int(((pred==0)&(y==0)).sum())
    p=tp/(tp+fp) if tp+fp else 0; r=tp/(tp+fn) if tp+fn else 0
    f=2*p*r/(p+r) if p+r else 0
    print(name, "n=",len(ok),"TP/FP/FN/TN=",tp,fp,fn,tn,"F1=",round(f,4))
m(ok["slither_vuln"].astype(str).str.lower().isin(["true","1"]).astype(int), "Slither")
m(ok["hybrid_vuln"].astype(str).str.lower().isin(["true","1"]).astype(int), "Hybrid")
print("ms/tệp Slither:", round(ok["slither_time"].astype(float).mean()*1000,1),
      "| Hybrid:", round(ok["hybrid_time"].astype(float).mean()*1000,1))
