# scripts/ml_unsupervised.py  (improved)
from sklearn.ensemble import IsolationForest
import pandas as pd
import numpy as np

df = pd.read_csv("data/outputs/enriched.csv")
scaled = ["flows_per_min_scaled","unique_src_ports_scaled","unique_dst_ports_scaled",
          "alert_count_scaled","max_severity_scaled"]

# Fallback: compute simple log1p if scaled columns not present
if not all(c in df.columns for c in scaled):
    raw = ["flows_per_min","unique_src_ports","unique_dst_ports","alert_count","max_severity"]
    for c in raw:
        cap = max(float(np.percentile(df[c],95)) if df[c].notna().any() else 1.0, 1.0)
        df[c+"_scaled"] = np.log1p(np.minimum(pd.to_numeric(df[c], errors="coerce").fillna(0), cap))

X = df[scaled].values

iso = IsolationForest(contamination=0.10, random_state=42)
df["ml_anomaly"] = iso.fit_predict(X)              # -1 outlier, 1 inlier
# decision_function: higher = more normal → invert so higher = more anomalous
df["ml_score"] = (-iso.decision_function(X)).round(6)
df["ml_tier"]  = df["ml_anomaly"].map({-1:"block_candidate", 1:"observe"})

df.to_csv("data/outputs/ml_unsupervised.csv", index=False)
print("[ok] wrote data/outputs/ml_unsupervised.csv")
