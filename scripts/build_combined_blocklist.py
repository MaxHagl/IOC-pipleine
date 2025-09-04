# scripts/build_combined_blocklist.py
import pandas as pd
import numpy as np
from pathlib import Path

IN = "data/outputs/enriched_with_ml.csv"
OUT = "outputs/blocklist_combined.tsv"

df = pd.read_csv(IN)

# Ensure columns exist (defensive)
for c in ["tier","ml_tier","ml_score","score",
          "flows_per_min","unique_dst_ports","unique_src_ports","alert_count","max_severity",
          "asn_org","country","reason"]:
    if c not in df.columns:
        df[c] = np.nan

# Quantile cutoff to separate “strong” ML anomalies
if df["ml_score"].notna().any():
    q90 = float(df["ml_score"].quantile(0.90))
else:
    q90 = np.inf  # no ml_score present ⇒ only rules will drive blocks

def fuse(row):
    rule = str(row.get("tier", "observe"))
    ml   = str(row.get("ml_tier", "observe"))
    ms   = float(row.get("ml_score", 0) if pd.notna(row.get("ml_score")) else 0)

    if rule == "block_candidate":
        return "block_candidate"
    if ml == "block_candidate" and ms >= q90:
        return "block_candidate"
    if ml == "block_candidate" or rule == "investigate":
        return "investigate"
    return "observe"

df["tier_combined"] = df.apply(fuse, axis=1)

# Simple ML "why" helper: flag raw features far above medians
meds = {
    "flows_per_min":   float(df["flows_per_min"].median(skipna=True)) if df["flows_per_min"].notna().any() else 0.0,
    "unique_dst_ports":float(df["unique_dst_ports"].median(skipna=True)) if df["unique_dst_ports"].notna().any() else 0.0,
    "unique_src_ports":float(df["unique_src_ports"].median(skipna=True)) if df["unique_src_ports"].notna().any() else 0.0,
    "alert_count":     float(df["alert_count"].median(skipna=True)) if df["alert_count"].notna().any() else 0.0,
    "max_severity":    float(df["max_severity"].median(skipna=True)) if df["max_severity"].notna().any() else 0.0,
}

def ml_why(row):
    parts = []
    for k, m in meds.items():
        try:
            v = float(row.get(k, 0) if pd.notna(row.get(k)) else 0)
            if m > 0 and v > 3 * m and v > 1:  # simple heuristic
                parts.append(f"{k} high ({v:.2f} > {3*m:.2f})")
        except Exception:
            pass
    return ", ".join(parts) if parts else "outlier behavior"

df["ml_reason"] = df.apply(ml_why, axis=1)

# Columns to write
out_cols = ["ip","score","ml_score","tier","ml_tier","tier_combined","asn_org","country","reason","ml_reason"]

# Final selection
final = (df[df["tier_combined"] == "block_candidate"]
         .sort_values(["ml_score","score"], ascending=False))

# Ensure output dir exists
Path(OUT).parent.mkdir(parents=True, exist_ok=True)

final[out_cols].to_csv(OUT, sep="\t", index=False)
print(f"[ok] wrote {OUT} with {len(final)} rows")
