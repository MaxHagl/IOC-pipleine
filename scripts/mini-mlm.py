from sklearn.ensemble import IsolationForest
import pandas as pd

df = pd.read_csv("data/outputs/enriched.csv")

# Select numeric features
X = df[["flows_per_min","unique_src_ports","unique_dst_ports","alert_count","max_severity","proto_count"]]

# Train anomaly detector
iso = IsolationForest(contamination=0.05, random_state=80)
df["ml_anomaly"] = iso.fit_predict(X)   # -1 = outlier, 1 = inlier
df["ml_score"] = iso.decision_function(X) * -1  # higher = more anomalous

# Map to tiers
df["ml_tier"] = df["ml_anomaly"].map({-1:"block_candidate", 1:"observe"})

df.to_csv("data/outputs/ml_unsupervised.csv", index=False)
