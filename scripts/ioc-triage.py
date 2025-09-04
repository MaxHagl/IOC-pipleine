#!/usr/bin/env python3
"""
IOC triage over Suricata/Zeek (T-Pot/logstash) telemetry.

Usage:
    python scripts/ioc_triage.py --input data/samples/raw.ndjson --hours 72 -vv
"""

import argparse
import json
import pathlib
import yaml
import orjson
import pandas as pd
from datetime import datetime, timedelta, timezone
import re
from collections import Counter
import numpy as np
import ipaddress
from collections import defaultdict
import logging
import time

# ---------- logging ----------
LOG = logging.getLogger("ioc_triage")

def stage(msg: str):
    LOG.info("=" * 78)
    LOG.info(msg)
    LOG.info("=" * 78)

def tick(msg: str):
    LOG.info("• %s", msg)

# ---------- helpers ----------
def ip_to_prefix(ip: str, v4_prefix=24, v6_prefix=48):
    try:
        ipobj = ipaddress.ip_address(ip)
        if isinstance(ipobj, ipaddress.IPv4Address):
            net = ipaddress.ip_network(f"{ip}/{v4_prefix}", strict=False)
        else:
            net = ipaddress.ip_network(f"{ip}/{v6_prefix}", strict=False)
        return str(net)
    except Exception:
        return ip

def parse_args():
    ap = argparse.ArgumentParser()
    ap.add_argument("--input", default="data/samples/raw.ndjson",
                    help="NDJSON file exported from Kibana/ES")
    ap.add_argument("--hours", type=int, default=72,
                    help="only include events within last N hours")
    ap.add_argument("--cases-dir", default="cases",
                    help="output dir for per-IP JSON casefiles")
    ap.add_argument("--blocklist", default="outputs/blocklist.txt",
                    help="path for (rules-only) blocklist output (txt)")
    ap.add_argument("--enriched-csv", default="data/outputs/enriched.csv",
                    help="path for per-IP features CSV")
    ap.add_argument("--config", default="scripts/config.yaml",
                    help="YAML with weights/thresholds/filters and ml settings")
    ap.add_argument("--apply", action="store_true",
                    help="(reserved) apply blocklist. keep off for honeypot data")
    ap.add_argument("-v","--verbose", action="count", default=0,
                    help="increase logging (use -v, -vv)")
    return ap.parse_args()

def _iso(ts: str):
    """Parse various ISO/Z stamps to aware datetime."""
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None

def get_any(doc: dict, keys: list[str]):
    """Nested get: 'a.b.c' path lookup across multiple candidate keys."""
    for k in keys:
        v, ok = doc, True
        for part in k.split('.'):
            if isinstance(v, dict) and part in v:
                v = v[part]
            else:
                ok = False
                break
        if ok and v not in (None, ""):
            return v
    return None

def load_events(path: str, hours: int):
    """Yield events from NDJSON within the time window."""
    cutoff = datetime.now(timezone.utc) - timedelta(hours=hours)
    with open(path, "rb") as f:
        for line in f:
            if not line.strip():
                continue
            try:
                doc = orjson.loads(line)
            except Exception:
                continue
            ts = get_any(doc, TS_KEYS)
            dt = _iso(ts) if isinstance(ts, str) else None
            if dt and dt >= cutoff:
                yield doc

# ---------- field maps (Suricata/Zeek/T-Pot common variants) ----------

SRC_KEYS = [
    "src_ip", "source.address", "flow.src_ip", "client_ip", "zeek.conn.id.orig_h", "netflow.src_addr"
]
SRC_PORT_KEYS = [
    "src_port", "source.port", "flow.src_port", "tunnel.src_port", "alert.source.port", "proxy_connection.local_port",
    "zeek.conn.id.orig_p", "netflow.src_port"
]
DST_PORT_KEYS = [
    "dest_port", "destination.port", "flow.dest_port", "flow.dst_port", "tunnel.dest_port", "alert.target.port",
    "proxy_connection.remote_port", "http.http_port", "zeek.conn.id.resp_p", "netflow.dest_port"
]
SEVERITY_KEYS = ["alert.severity", "eve.alert.severity"]
SIG_KEYS = ["alert.signature", "eve.alert.signature", "rule.msg"]
PROTO_KEYS = ["proto", "flow.proto", "network.transport", "zeek.conn.proto", "l4_proto"]
TS_KEYS = ["@timestamp", "timestamp", "ts", "event_timestamp", "flow.start"]

# ---------- aggregation ----------

def agg_per_ip(events, cfg):
    """
    Aggregate features per source IP and also return full per-IP buckets
    for reasons/port samples.
    """
    ex_dst = set(cfg.get("filters", {}).get("exclude_dst_ports", []))
    sig_re = cfg.get("filters", {}).get("exclude_signatures_regex", "")
    sig_rx = re.compile(sig_re) if sig_re else None

    buckets: dict[str, dict] = {}

    for idx, e in enumerate(events, 1):
        ip = get_any(e, SRC_KEYS)
        if not ip:
            continue

        b = buckets.setdefault(
            ip,
            {
                "cnt": 0,
                "times": [],
                "src_ports": set(),
                "dst_ports": set(),
                "src_port_counts": Counter(),
                "dst_port_counts": Counter(),
                "severities": [],
                "sigs": set(),
                "sig_counts": Counter(),
                "protos": set(),
                "seen": set(),  # light dedupe within an IP
            },
        )

        # noise filtering by signature
        sig = get_any(e, SIG_KEYS)
        if sig_rx and isinstance(sig, str) and sig_rx.search(sig):
            continue

        # ports
        sp = get_any(e, SRC_PORT_KEYS)
        dp = get_any(e, DST_PORT_KEYS)

        # noise filtering by destination port (e.g., your Kibana/rev-proxy)
        try:
            if dp is not None and int(str(dp)) in ex_dst:
                continue
        except Exception:
            pass

        # timestamp for dedupe/rate
        ts = get_any(e, TS_KEYS)
        key = (ts, str(sp), str(dp), str(sig))
        if ts and key in b["seen"]:
            continue
        if ts:
            b["seen"].add(key)
            dt = _iso(ts)
            if dt:
                b["times"].append(dt)

        # incrementals
        b["cnt"] += 1

        if sp is not None:
            try:
                sp_i = int(str(sp))
                b["src_ports"].add(sp_i)
                b["src_port_counts"][sp_i] += 1
            except Exception:
                pass

        if dp is not None:
            try:
                dp_i = int(str(dp))
                b["dst_ports"].add(dp_i)
                b["dst_port_counts"][dp_i] += 1
            except Exception:
                pass

        # signatures & severities
        if sig:
            s = str(sig)
            b["sigs"].add(s)
            b["sig_counts"][s] += 1

        sev = get_any(e, SEVERITY_KEYS)
        if sev is not None:
            try:
                b["severities"].append(int(str(sev)))
            except Exception:
                pass

        proto = get_any(e, PROTO_KEYS)
        if proto:
            b["protos"].add(str(proto).lower())

        if idx % 100000 == 0:
            LOG.info("  aggregated %d events...", idx)

    # finalize rows
    rows = []
    for ip, b in buckets.items():
        times = sorted(b["times"])
        if len(times) >= 2:
            span_min = max(1.0, (times[-1] - times[0]).total_seconds() / 60.0)
        else:
            span_min = 1.0

        flows_per_min = round(b["cnt"] / span_min, 6)
        unique_src_ports = len(b["src_ports"])
        unique_dst_ports = len(b["dst_ports"])
        alert_count = len(b["sigs"]) if (b["severities"] or b["sigs"]) else 0
        max_severity = max(b["severities"]) if b["severities"] else 0
        proto_count = len(b["protos"])

        # burstiness (per-minute variance / mean)
        per_min = {}
        for dt in b["times"]:
            key = dt.replace(second=0, microsecond=0)
            per_min[key] = per_min.get(key, 0) + 1
        if per_min:
            vals = np.array(list(per_min.values()), dtype=float)
            mean_v = vals.mean()
            std_v  = vals.std(ddof=0)
            burstiness = float(std_v / mean_v) if mean_v > 0 else 0.0
        else:
            burstiness = 0.0

        # port entropy + top-port dominance
        def _entropy(counter: Counter):
            total = sum(counter.values())
            if total <= 0:
                return 0.0
            ps = np.array([c/total for c in counter.values()], dtype=float)
            return float(-(ps * np.log2(np.clip(ps, 1e-12, 1))).sum())

        dst_entropy = _entropy(b["dst_port_counts"])
        src_entropy = _entropy(b["src_port_counts"])
        total_ports = sum(b["dst_port_counts"].values())
        top_dst = float(max(b["dst_port_counts"].values()))/total_ports if total_ports else 0.0  # 0..1

        rows.append(
            {
                "ip": ip,
                "flows_per_min": flows_per_min,
                "unique_src_ports": unique_src_ports,
                "unique_dst_ports": unique_dst_ports,
                "alert_count": alert_count,
                "max_severity": max_severity,
                "proto_count": proto_count,
                "burstiness": round(burstiness, 6),
                "dst_port_entropy": round(dst_entropy, 6),
                "src_port_entropy": round(src_entropy, 6),
                "top_dst_port_ratio": round(top_dst, 6),
            }
        )

    df = pd.DataFrame(rows)
    return df, buckets

# ---------- explain helpers ----------

def top_feature_reasons(row, weights, k=3):
    """Uses *scaled* features for explainability."""
    feats = [
        ("flows/min",        float(row.get("flows_per_min_scaled", 0.0))   * weights.get("flows_per_min", 0.0)),
        ("unique dst ports", float(row.get("unique_dst_ports_scaled", 0.0))* weights.get("unique_dst_ports", 0.0)),
        ("unique src ports", float(row.get("unique_src_ports_scaled", 0.0))* weights.get("unique_src_ports", 0.0)),
        ("alert count",      float(row.get("alert_count_scaled", 0.0))     * weights.get("alert_count", 0.0)),
        ("max severity",     float(row.get("max_severity_scaled", 0.0))    * weights.get("max_severity", 0.0)),
    ]
    feats = sorted(feats, key=lambda x: x[1], reverse=True)
    feats = [(name, round(val, 3)) for name, val in feats if val > 0][:k]
    return ", ".join(f"{name} (+{val})" for name, val in feats) if feats else "baseline activity"

def summarize_bucket_signals(b, sig_exclude_rx=None, top_n=3):
    """
    Build a compact reason string from signatures and ports.
    Allows excluding noisy signatures at *reason* time (even if we didn't filter them out at ingest).
    """
    sig_counts = b.get("sig_counts", Counter())
    if sig_exclude_rx:
        sig_counts = Counter({s:c for s,c in sig_counts.items() if not sig_exclude_rx.search(s)})

    # Top signatures
    sigs = ", ".join(f"{s}×{c}" for s, c in sig_counts.most_common(top_n))

    # Top ports
    dports = ", ".join(str(p) for p, _ in b.get("dst_port_counts", {}).most_common(top_n))
    sports = ", ".join(str(p) for p, _ in b.get("src_port_counts", {}).most_common(top_n))

    parts = []
    if sigs:   parts.append(f"top sigs: {sigs}")
    if dports: parts.append(f"dst ports: {dports}")
    if sports: parts.append(f"src ports: {sports}")
    return " | ".join(parts) if parts else ""

def write_casefiles(df: pd.DataFrame, enricher, outdir: str, buckets: dict[str, dict], cfg=None):
    out = []
    pathlib.Path(outdir).mkdir(parents=True, exist_ok=True)
    w = (cfg or {}).get("score", {}).get("weights", {})
    for i, (_, r) in enumerate(df.iterrows(), 1):
        ip = r["ip"]
        meta = {}
        try:
            meta_geo = enricher.geoip(ip) if enricher else {}
            meta_asn = enricher.asn_lookup(ip) if enricher else {}
            meta_whois = enricher.whois_org(ip) if enricher else {}
            meta |= meta_geo | meta_asn | meta_whois
        except Exception:
            pass

        feat_reason = top_feature_reasons(r, w, k=3)
        sig_port_reason = summarize_bucket_signals(
            buckets.get(ip, {}),
            sig_exclude_rx=(cfg or {}).get("_reason_sig_rx")
        )
        block_reason = feat_reason if not sig_port_reason else f"{feat_reason} | {sig_port_reason}"

        case = {
            "ip": ip,
            **meta,
            "score": float(r.get("score", 0.0)),
            "tier": r.get("tier", "observe"),
            "reason": block_reason,
            "reasoning": {
                "flows_per_min": float(r.get("flows_per_min", 0.0)),
                "unique_src_ports": int(r.get("unique_src_ports", 0)),
                "unique_dst_ports": int(r.get("unique_dst_ports", 0)),
                "alert_count": int(r.get("alert_count", 0)),
                "max_severity": int(r.get("max_severity", 0)),
                "proto_count": int(r.get("proto_count", 0)),
            },
            "samples": {
                "top_src_ports": sorted(list(buckets.get(ip, {}).get("src_ports", [])))[:5],
                "top_dst_ports": sorted(list(buckets.get(ip, {}).get("dst_ports", [])))[:5],
            },
        }
        with open(f"{outdir}/{ip}.json", "w") as f:
            json.dump(case, f, indent=2)
        out.append(case)

        if i % 500 == 0:
            LOG.info("  casefiles: %d/%d", i, len(df))
    return out

def write_blocklist(df: pd.DataFrame, path: str, buckets: dict[str, dict], cfg: dict):
    pathlib.Path(path).parent.mkdir(parents=True, exist_ok=True)
    w = cfg.get("score", {}).get("weights", {})
    cols = ["ip","score","tier","reason"]
    out_lines = ["\t".join(cols)]
    for _, r in df[df["tier"] == "block_candidate"].sort_values("score", ascending=False).iterrows():
        ip = r["ip"]
        feat_reason = top_feature_reasons(r, w, k=3)
        sig_port_reason = summarize_bucket_signals(
            buckets.get(ip, {}),
            sig_exclude_rx=(cfg or {}).get("_reason_sig_rx")
        )

        block_reason = feat_reason if not sig_port_reason else f"{feat_reason} | {sig_port_reason}"
        out_lines.append("\t".join([
            ip,
            f'{float(r["score"]):.3f}',
            str(r["tier"]),
            block_reason.replace("\t"," ").strip()
        ]))
    with open(path, "w") as f:
        f.write("\n".join(out_lines) + ("\n" if out_lines else ""))
    return [r["ip"] for _, r in df[df["tier"]=="block_candidate"].iterrows()]

# ---------- main ----------

def main():
    args = parse_args()

    # logging setup
    level = logging.WARNING
    if args.verbose == 1:
        level = logging.INFO
    elif args.verbose >= 2:
        level = logging.DEBUG
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)-7s %(name)s: %(message)s",
        datefmt="%H:%M:%S",
    )

    # load config
    stage("Load configuration")
    with open(args.config, "r") as fh:
        cfg = yaml.safe_load(fh) or {}

    # reason/explain regex for noisy sigs (separate from ingest filtering)
    reason_sig_re = cfg.get("reasons", {}).get("exclude_signatures_regex", "")
    cfg["_reason_sig_rx"] = re.compile(reason_sig_re) if reason_sig_re else None

    # enrichment toggles (placeholders; enricher may use them if implemented)
    enrich_cfg = cfg.get("enrichment", {})
    ENRICH_ENABLE = bool(enrich_cfg.get("enabled", True))
    ENRICH_RDNS   = bool(enrich_cfg.get("enable_rdns", False))
    RDNS_TIMEOUT  = float(enrich_cfg.get("rdns_timeout_s", 1.0))
    tick(f"Enrichment enabled={ENRICH_ENABLE}, rDNS={ENRICH_RDNS}, rDNS_timeout={RDNS_TIMEOUT}s")

    # --- NEW: combine/fusion thresholds from config
    combine_cfg = cfg.get("combine", {})
    MIN_ML_CONF_FOR_BLOCK = float(combine_cfg.get("min_ml_conf_for_block", 0.80))
    MAX_ML_PVALUE_FOR_BLOCK = float(combine_cfg.get("max_ml_pvalue_for_block", 0.02))
    RULE_BLOCKS_STAY_BLOCK = bool(combine_cfg.get("rule_blocks_stay_block", True))

    # --- NEW: ML reason tuning knobs
    reasons_cfg = cfg.get("reasons", {})
    ML_REASON_MIN_Z = float(reasons_cfg.get("ml_reason_min_z", 1.0))  # lowered from 1.5
    ML_REASON_TOPK   = int(reasons_cfg.get("ml_reason_topk", 3))

    # optional enrichment (safe to be None)
    tick("Initialize enrichment providers")
    enricher = None
    try:
        from providers import Enricher
        city_db = cfg.get("enrichment", {}).get("geolite2_db") or None
        asn_db  = cfg.get("enrichment", {}).get("asn_db") or None
        enricher = Enricher(city_db, asn_db)
    except Exception:
        enricher = None  # continue without enrichment

    # ingest
    stage("Ingest NDJSON")
    t0 = time.time()
    events = list(load_events(args.input, args.hours))
    tick(f"Load finished in {time.time()-t0:.2f}s")
    if not events:
        pathlib.Path(args.enriched_csv).parent.mkdir(parents=True, exist_ok=True)
        pd.DataFrame(columns=["ip"]).to_csv(args.enriched_csv, index=False)
        LOG.warning("[warn] no events read from input within time window. wrote empty CSV.")
        return
    else:
        tick(f"Events in window: {len(events)}")

    # aggregate
    stage("Aggregate per-IP features")
    t0 = time.time()
    df, buckets = agg_per_ip(events, cfg)
    tick(f"Aggregation finished in {time.time()-t0:.2f}s")
    if df.empty:
        pathlib.Path(args.enriched_csv).parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(args.enriched_csv, index=False)
        LOG.info("[ok] no rows to score; wrote empty CSV.")
        return
    tick(f"Unique IPs: {len(df)}")

    # --- NEW: enrich DF with ASN/Geo (fills asn_org/country in outputs)
    stage("Enrich IP metadata into DataFrame (ASN/Geo)")
    if ENRICH_ENABLE and enricher is not None and not df.empty:
        def enrich_ip(ip):
            meta = {}
            try:
                meta.update(enricher.asn_lookup(ip) or {})
            except Exception:
                pass
            try:
                meta.update(enricher.geoip(ip) or {})
            except Exception:
                pass
            return pd.Series({
                "asn_org": meta.get("asn_org", ""),
                "country": meta.get("country", "") or meta.get("country_iso", "") or meta.get("country_name", "")
            })
        t0 = time.time()
        df[["asn_org", "country"]] = df["ip"].astype(str).apply(enrich_ip)
        tick(f"Enrichment completed in {time.time()-t0:.2f}s (filled asn_org/country)")
    else:
        for col in ("asn_org","country"):
            if col not in df.columns:
                df[col] = ""
        tick("Enrichment skipped (disabled or no enricher)")

    # --- ensure numeric types
    for c in ["flows_per_min", "unique_dst_ports", "unique_src_ports", "alert_count", "max_severity",
              "burstiness","dst_port_entropy","src_port_entropy","top_dst_port_ratio"]:
        if c in df.columns:
            df[c] = pd.to_numeric(df[c], errors="coerce").fillna(0)

    # --- log+cap scaling (P95 caps)
    stage("Scale features & rule-based scoring")
    FEATS = ["flows_per_min","unique_dst_ports","unique_src_ports","alert_count","max_severity"]
    caps = {c: float(np.percentile(df[c], 95)) if df[c].notna().any() else 1.0 for c in FEATS}
    for c in FEATS:
        cap = max(caps[c], 1.0)
        df[c+"_scaled"] = np.log1p(np.minimum(df[c], cap))

    # scale engineered features like the rest (log1p)
    for c, cap_default in [("burstiness", 10.0), ("dst_port_entropy", 16.0),
                           ("src_port_entropy", 16.0), ("top_dst_port_ratio", 1.0)]:
        if c in df.columns:
            cap = cap_default if c == "top_dst_port_ratio" else (
                float(np.percentile(df[c], 95)) if df[c].notna().any() else cap_default
            )
            cap = max(cap, 1e-6)
            df[c + "_scaled"] = np.log1p(np.minimum(df[c], cap))
        else:
            df[c + "_scaled"] = 0.0

    # --- score with scaled features (rule-based)
    w = cfg.get("score", {}).get("weights", {})
    thresholds = cfg.get("score", {}).get("thresholds", {"block": 6.0, "investigate": 3.5})

    df["score"] = (
        df.get("flows_per_min_scaled", 0)   * w.get("flows_per_min", 0.0) +
        df.get("unique_dst_ports_scaled", 0)* w.get("unique_dst_ports", 0.0) +
        df.get("unique_src_ports_scaled", 0)* w.get("unique_src_ports", 0.0) +
        df.get("alert_count_scaled", 0)     * w.get("alert_count", 0.0) +
        df.get("max_severity_scaled", 0)    * w.get("max_severity", 0.0)
    ).round(3)

    df["tier"] = df["score"].apply(
        lambda v: "block_candidate" if v >= thresholds.get("block", 6.0)
        else ("investigate" if v >= thresholds.get("investigate", 3.5) else "observe")
    )

    # ---- Unsupervised ML (optional) ----
    stage("Unsupervised ML (anomaly detection)")
    ml_cfg = cfg.get("ml", {}).get("unsupervised", {})
    ml_enabled    = bool(ml_cfg.get("enabled", False))
    contamination = float(ml_cfg.get("contamination", 0.10))
    strong_q_cfg  = ml_cfg.get("strong_quantile", None)   # e.g. 0.95
    use_ensemble  = bool(ml_cfg.get("ensemble", True))
    lof_neighbors = int(ml_cfg.get("lof_neighbors", 35))
    pyod_enabled  = bool(ml_cfg.get("pyod_enabled", True))

    df["ml_score"]      = np.nan
    df["ml_tier"]       = np.nan
    df["ml_confidence"] = np.nan
    df["ml_pvalue"]     = np.nan

    ML_FEATS = [
        "flows_per_min_scaled",
        "unique_src_ports_scaled",
        "unique_dst_ports_scaled",
        "alert_count_scaled",
        "max_severity_scaled",
        "burstiness_scaled",
        "dst_port_entropy_scaled",
        "src_port_entropy_scaled",
        "top_dst_port_ratio_scaled",
    ]

    if ml_enabled:
        try:
            from sklearn.ensemble import IsolationForest
            X = df[ML_FEATS].values

            t0 = time.time()
            tick("IsolationForest fit_predict()")
            iso = IsolationForest(contamination=contamination, random_state=42)
            iso_flags = iso.fit_predict(X)             # -1/1
            iso_score = -iso.decision_function(X)      # higher = worse
            tick(f"IsolationForest done in {time.time()-t0:.2f}s")

            if use_ensemble:
                from sklearn.neighbors import LocalOutlierFactor
                from sklearn.svm import OneClassSVM

                t0 = time.time()
                tick("LocalOutlierFactor fit_predict()")
                lof = LocalOutlierFactor(n_neighbors=lof_neighbors, contamination=contamination)
                lof_flags = lof.fit_predict(X)  # -1/1
                lof_score = -getattr(lof, "negative_outlier_factor_", np.zeros(len(df)))
                tick(f"LOF done in {time.time()-t0:.2f}s")

                t0 = time.time()
                tick("OneClassSVM fit/predict()")
                oc = OneClassSVM(gamma="scale", nu=min(0.49, max(0.01, contamination)))
                oc.fit(X)
                oc_flags = oc.predict(X)  # -1/1
                oc_score = -oc.decision_function(X)
                tick(f"OCSVM done in {time.time()-t0:.2f}s")

                votes = ((iso_flags == -1).astype(int)
                       + (lof_flags == -1).astype(int)
                       + (oc_flags  == -1).astype(int))
                final_flag = np.where(votes >= 2, -1, 1)

                def rank01(v): return pd.Series(v).rank(method="average", pct=True).values
                blended = (rank01(iso_score) + rank01(lof_score) + rank01(oc_score)) / 3.0

                df["ml_score"] = blended
                df["ml_tier"]  = pd.Series(final_flag).map({-1:"block_candidate", 1:"observe"}).values
                tick(f"ML ensemble: IF + LOF + OCSVM, contamination={contamination:.3f}")
            else:
                df["ml_score"] = (pd.Series(iso_score).rank(method="average", pct=True)).values
                df["ml_tier"]  = pd.Series(iso_flags).map({-1:"block_candidate", 1:"observe"}).values
                tick(f"ML IsolationForest: contamination={contamination:.3f}")

            # Optional PyOD blend
            if pyod_enabled:
                try:
                    t0 = time.time()
                    tick("PyOD HBOS+COPOD fit()")
                    from pyod.models.hbos import HBOS
                    from pyod.models.copod import COPOD
                    hbos = HBOS(); cop = COPOD()
                    hbos.fit(X); cop.fit(X)
                    hbos_score = hbos.decision_scores_
                    cop_score  = cop.decision_scores_
                    def rank01(v): return pd.Series(v).rank(method="average", pct=True).values
                    extra = (rank01(hbos_score) + rank01(cop_score)) / 2.0
                    df["ml_score"] = (df["ml_score"].fillna(0)*0.5 + pd.Series(extra)*0.5)
                    tick(f"PyOD done in {time.time()-t0:.2f}s (HBOS+COPOD blended)")
                except Exception as e:
                    LOG.warning("[warn] PyOD not available/failed: %s", e)

            # Confidence & strong cut
            strong_q = float(strong_q_cfg) if strong_q_cfg is not None else (1.0 - contamination/2.0)
            ml_cut = float(df["ml_score"].quantile(strong_q)) if df["ml_score"].notna().any() else np.inf
            margin = np.clip((df["ml_score"] - ml_cut) / (1.0 - ml_cut + 1e-9), 0.0, 1.0)
            df["ml_confidence"] = (0.5 * df["ml_score"].fillna(0) + 0.5 * margin.fillna(0))

            # p-values (rank tail prob; smaller p = more anomalous)
            s = df["ml_score"].values
            if np.isfinite(s).all() and df["ml_score"].notna().any():
                ranks = pd.Series(s).rank(method="average", pct=True).values
                df["ml_pvalue"] = 1.0 - ranks
            else:
                df["ml_pvalue"] = np.nan

            tick(f"ML strong_quantile={strong_q:.3f}; ml_cut={ml_cut:.6f}")
            tick(f"ML outliers (raw): {(df['ml_tier']=='block_candidate').sum()} of {len(df)}")

        except Exception as e:
            LOG.warning("[warn] ML unsupervised skipped (sklearn error: %s)", e)
            ml_enabled = False
    else:
        tick("ML disabled in config")

    # Combined tier
    stage("Fuse rule score + ML into combined tier")
    df["tier_combined"] = df["tier"]
    if ml_enabled and df["ml_score"].notna().any():
        strong_q = float(strong_q_cfg) if strong_q_cfg is not None else (1.0 - contamination/2.0)
        ml_cut = float(df["ml_score"].quantile(strong_q)) if df["ml_score"].notna().any() else np.inf
        tick(f"Combine thresholds: min_conf={MIN_ML_CONF_FOR_BLOCK:.2f}, max_p={MAX_ML_PVALUE_FOR_BLOCK:.3f}, rule_blocks_stay={RULE_BLOCKS_STAY_BLOCK}")

        def fuse(row):
            rule = str(row.get("tier", "observe"))
            ml   = str(row.get("ml_tier", "observe"))
            ms   = row.get("ml_score", np.nan)
            pv   = row.get("ml_pvalue", np.nan)
            conf = float(row.get("ml_confidence", 0.0))

            # 1) Rule hard blocks remain blocks (configurable)
            if RULE_BLOCKS_STAY_BLOCK and rule == "block_candidate":
                return "block_candidate"

            # 2) Strong ML evidence -> block (conf & rarity configurable)
            if (ml == "block_candidate"
                and pd.notna(ms) and ms >= ml_cut
                and pd.notna(conf) and conf >= MIN_ML_CONF_FOR_BLOCK
                and pd.notna(pv) and pv <= MAX_ML_PVALUE_FOR_BLOCK):
                return "block_candidate"

            # 3) Otherwise, any ML outlier or rule investigate -> investigate
            if ml == "block_candidate" or rule == "investigate":
                return "investigate"

            # 4) Default
            return "observe"

        df["tier_combined"] = df.apply(fuse, axis=1)
        tick(f"Combined blocks: {(df['tier_combined']=='block_candidate').sum()} | "
             f"investigate: {(df['tier_combined']=='investigate').sum()} | "
             f"observe: {(df['tier_combined']=='observe').sum()}")

    # Reasons
    stage("Build human-readable reasons")
    df["reason"] = df.apply(lambda r: (
        (lambda fr, sr: fr if not sr else f"{fr} | {sr}")(
            top_feature_reasons(r, w, k=3),
            summarize_bucket_signals(buckets.get(r["ip"], {}), sig_exclude_rx=cfg.get("_reason_sig_rx"))
        )
    ), axis=1)

    # ML reasons via robust z-scores (MAD)
    base_feats = ["flows_per_min","unique_dst_ports","unique_src_ports","alert_count","max_severity",
                  "burstiness","dst_port_entropy","src_port_entropy","top_dst_port_ratio"]
    centers = {c: float(df[c].median()) if c in df else 0.0 for c in base_feats}
    mads    = {c: float((df[c] - centers[c]).abs().median()) if (c in df and df[c].notna().any()) else 0.0
               for c in base_feats}

    def ml_why(row, topk=ML_REASON_TOPK):
        # robust z using MAD around medians
        contribs = []
        zmap = []
        for c in base_feats:
            if c not in row:
                continue
            v = float(row.get(c, 0.0))
            m = centers.get(c, 0.0)
            mad = mads.get(c, 0.0)
            z = 0.0 if mad <= 0 else (v - m) / (1.4826 * mad)
            zmap.append((c, z, v, m))
            if z >= ML_REASON_MIN_Z:
                contribs.append((c, z, v, m))

        contribs.sort(key=lambda x: x[1], reverse=True)

        if contribs:
            parts = [f"{c} high (z≈{z:.1f}, {v:.2f} vs med {m:.2f})"
                     for c, z, v, m in contribs[:topk]]
            return ", ".join(parts)

        # Fallback: pick the top features by z even if < threshold
        zmap.sort(key=lambda x: x[1], reverse=True)
        top = zmap[:max(1, min(2, topk))]  # 1–2 items
        if top:
            parts = [f"{c} slightly high (z≈{z:.1f}, {v:.2f} vs med {m:.2f})"
                     for c, z, v, m in top]
            return ", ".join(parts)

        return "outlier behavior"

    df["ml_reason"] = df.apply(ml_why, axis=1)

    # ---- Analyst labels (optional) ----
    stage("Apply analyst labels (if present)")
    labels_path = pathlib.Path("labels/labels.csv")
    if "label" not in df.columns:
        df["label"] = ""

    if labels_path.exists():
        try:
            lab = pd.read_csv(labels_path)
            lab = lab.dropna(subset=["ip","label"])
            lab["ip"] = lab["ip"].astype(str).str.strip()
            lab["label"] = lab["label"].str.strip().str.lower()  # {allow, investigate, block}

            df = df.drop(columns=["label"], errors="ignore").merge(
                lab[["ip","label"]], on="ip", how="left"
            )

            # Train a light calibrator if enough labels present
            lab_df = df[df["label"].isin(["block","allow"])].copy()
            if len(lab_df) >= int(cfg.get("labels", {}).get("min_samples", 100)):
                from sklearn.linear_model import LogisticRegression
                feats = [
                    "flows_per_min","unique_dst_ports","unique_src_ports","alert_count","max_severity",
                    "burstiness","dst_port_entropy","src_port_entropy","top_dst_port_ratio","ml_score"
                ]
                for f in feats:
                    if f not in lab_df.columns: lab_df[f] = 0.0
                Xlab = lab_df[feats].fillna(0).values
                ylab = (lab_df["label"] == "block").astype(int).values

                lg = LogisticRegression(max_iter=1000, class_weight="balanced")
                lg.fit(Xlab, ylab)

                for f in feats:
                    if f not in df.columns: df[f] = 0.0
                df["ml_calibrated_prob_block"] = lg.predict_proba(df[feats].fillna(0).values)[:,1]

                # Fuse calibrated probability into final tier
                hi = float(cfg.get("labels", {}).get("calibrate_block_thresh", 0.90))
                mid = float(cfg.get("labels", {}).get("calibrate_investigate_thresh", 0.60))

                df.loc[df["ml_calibrated_prob_block"] >= hi, "tier_combined"] = "block_candidate"
                df.loc[(df["ml_calibrated_prob_block"] >= mid) & (df["tier_combined"]=="observe"),
                    "tier_combined"] = "investigate"
                tick("Analyst labels used to calibrate (logistic)")
            else:
                tick(f"Labels present but not enough to calibrate (got {len(lab_df)})")
        except Exception as e:
            LOG.warning("[warn] Failed to apply analyst labels: %s", e)
    else:
        tick("No labels/labels.csv; skipping analyst calibration")

    # write CSV (rule + ML + combined)
    stage("Write outputs (CSV, casefiles, blocklists)")
    pathlib.Path(args.enriched_csv).parent.mkdir(parents=True, exist_ok=True)
    df.to_csv(args.enriched_csv, index=False)
    tick(f"Wrote {args.enriched_csv}")

    # casefiles + (rules-only) blocklist
    write_casefiles(df, enricher, args.cases_dir, buckets, cfg=cfg)
    tick(f"Wrote casefiles into {args.cases_dir}")
    ips_rules = write_blocklist(df, args.blocklist, buckets, cfg)
    tick(f"Wrote rules-only blocklist: {args.blocklist} (IPs={len(ips_rules)})")

    # combined TSV for ops
    out_cols = ["ip","score","ml_score","tier","ml_tier","tier_combined","asn_org","country","reason","ml_reason",
                "ml_confidence","ml_pvalue","label"]
    for c in out_cols:
        if c not in df.columns:
            df[c] = ""
    final = df[df["tier_combined"] == "block_candidate"].copy()
    sort_cols = [c for c in ["ml_score","score"] if c in final.columns]
    if sort_cols:
        final = final.sort_values(sort_cols, ascending=False)
    pathlib.Path("outputs").mkdir(parents=True, exist_ok=True)
    final = final.reindex(columns=out_cols).fillna("")
    final.to_csv("outputs/blocklist_combined.tsv", sep="\t", index=False)
    tick("Wrote outputs/blocklist_combined.tsv")

    # optional /24 (and /48 IPv6) aggregation of combined blocks
    agg_enabled = bool(cfg.get("aggregation", {}).get("prefix_enabled", True))
    v4_pref = int(cfg.get("aggregation", {}).get("ipv4_prefix_len", 24))
    v6_pref = int(cfg.get("aggregation", {}).get("ipv6_prefix_len", 48))

    if agg_enabled and not final.empty:
        final["prefix"] = final["ip"].astype(str).apply(lambda x: ip_to_prefix(x, v4_prefix=v4_pref, v6_prefix=v6_pref))
        grp = final.groupby("prefix", as_index=False).agg({
            "ml_score": "max",
            "score": "max",
            "asn_org": lambda s: Counter([x for x in s if x]).most_common(1)[0][0] if any(s) else "",
            "country": lambda s: Counter([x for x in s if x]).most_common(1)[0][0] if any(s) else "",
            "reason":  lambda s: s.iloc[0] if len(s) else "",
            "ml_reason": lambda s: s.iloc[0] if len(s) else "",
        })
        grp["count_ips"] = final.groupby("prefix")["ip"].nunique().values
        grp = grp.sort_values(["ml_score","score"], ascending=False)

        outp = "outputs/blocklist_combined_prefix.tsv"
        grp[["prefix","count_ips","score","ml_score","asn_org","country","reason","ml_reason"]].to_csv(outp, sep="\t", index=False)
        tick(f"Wrote {outp} with {len(grp)} prefixes")

    LOG.info("[ok] wrote outputs/blocklist_combined.tsv with %d rows", len(final))

    # summary
    LOG.info("[ok] per-IP rows: %d | rules-only blocks: %d | combined blocks: %d",
             len(df), len(ips_rules), len(final))
    LOG.info("[paths] csv=%s cases_dir=%s blocklist_rules=%s blocklist_combined=%s",
             args.enriched_csv, args.cases_dir, args.blocklist, "outputs/blocklist_combined.tsv")

# ---------- constants moved to bottom for readability ----------
SRC_KEYS = SRC_KEYS
SRC_PORT_KEYS = SRC_PORT_KEYS
DST_PORT_KEYS = DST_PORT_KEYS
SEVERITY_KEYS = SEVERITY_KEYS
SIG_KEYS = SIG_KEYS
PROTO_KEYS = PROTO_KEYS
TS_KEYS = TS_KEYS

if __name__ == "__main__":
    main()
