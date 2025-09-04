# scripts/compare_ml_vs_rules.py
import pandas as pd

rules = pd.read_csv("data/outputs/enriched.csv")              # has: tier, score, reason, asn_org, country...
ml    = pd.read_csv("data/outputs/ml_unsupervised.csv")       # has: ml_tier, ml_score, ml_anomaly

df = rules.merge(ml[["ip","ml_tier","ml_score","ml_anomaly"]], on="ip", how="left")

# Quick view
print("Rule tiers:\n", df["tier"].value_counts(), "\n")
print("ML tiers:\n",   df["ml_tier"].value_counts(), "\n")

# Where they disagree
disagree = df[df["tier"] != df["ml_tier"]]
print("Disagreements:", len(disagree))
print(disagree.sort_values("ml_score", ascending=False)
      [["ip","score","tier","ml_score","ml_tier","reason"]]
      .head(30).to_string(index=False))

# Save a merged CSV you can filter in Excel/Kibana
df.to_csv("data/outputs/enriched_with_ml.csv", index=False)
print("[ok] wrote data/outputs/enriched_with_ml.csv")
