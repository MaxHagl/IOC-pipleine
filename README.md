# IOC Triage Pipeline

IOC triage over Suricata/Zeek (T-Pot/logstash) telemetry.  
This pipeline ingests honeypot logs, aggregates features per source IP, and applies **rule-based scoring + unsupervised ML** to detect malicious behavior.  
Outputs include enriched CSVs, JSON casefiles, and blocklists (per-IP and prefix rollups).

---

## 🚀 Features
- **Ingest** Suricata/Zeek/T-Pot NDJSON logs
- **Aggregate** per-IP features: flows/min, unique ports, entropy, burstiness
- **Rule-based scoring** (configurable weights/thresholds in `config.yaml`)
- **Unsupervised ML** (IsolationForest, LOF, OCSVM, optional PyOD HBOS+COPOD)
- **Fusion** of rules + ML into combined tiers (`observe`, `investigate`, `block_candidate`)
- **Enrichment** (ASN, GeoIP, optional rDNS)
- **Analyst loop**: supply `labels/labels.csv` to improve detection via logistic regression
- **Outputs**:
  - `data/outputs/enriched.csv` → all per-IP features
  - `cases/<IP>.json` → JSON casefiles
  - `outputs/blocklist.txt` → rules-only
  - `outputs/blocklist_combined.tsv` → fused ML + rules
  - `outputs/blocklist_combined_prefix.tsv` → /24 + /48 prefix aggregation

---

## 📦 Setup

### Requirements
Python 3.10+ and pip:

```bash
pip install -r requirements.txt
```
(Optional) If you want ML extras:

```bash
pip install pyod scikit-learn
```
🐳 Docker
Build and run inside Docker:

```bash
docker build -t ioc-triage .
docker run -it --rm -v $(pwd):/app ioc-triage \
    python scripts/ioc_triage.py --input data/samples/raw.ndjson --hours 72 -vv
```
⚙️ Configuration
All settings live in scripts/config.yaml:

Filters (ports, signatures)

Rule weights & thresholds

ML toggles & parameters

Enrichment (GeoIP / ASN DBs)

Analyst label thresholds

Prefix aggregation

Example snippet:

```yaml
score:
  weights:
    flows_per_min: 2.0
    unique_dst_ports: 1.6
    unique_src_ports: 1.3
    alert_count: 0.8
    max_severity: 0.6
  thresholds:
    block: 7.0
    investigate: 3.5
```
📝 Usage
Run triage:

```bash
python scripts/ioc_triage.py \
    --input data/samples/raw.ndjson \
    --hours 72 \
    -vv
```
Outputs will appear under data/outputs/, cases/, and outputs/.

🔍 Example Output
ip	score	ml_score	tier	ml_tier	tier_combined	reason
61.184.87.135	9.455	0.944	block_candidate	block	block_candidate	flows/min high, burstiness high, multiple ports

🙌 Contributing
Tune weights in config.yaml

Add new enrichment providers under providers/

Submit PRs for feature ideas (e.g., deep learning models)
