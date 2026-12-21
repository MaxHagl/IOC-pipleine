# Network alert triage

I built this Python pipeline to turn Suricata and Zeek records into a shorter list of cases to review. It groups events by source IP, calculates activity features and combines rule scores with anomaly scores.

A high score is a reason to inspect the underlying events. Shared addresses, bursty traffic and short observation windows can all affect the ranking.

## Reviewing results

| Output | What to check |
| --- | --- |
| `data/outputs/enriched.csv` | Per-source features and scores |
| `cases/` | JSON case files for individual sources |
| `outputs/` | Candidate lists for review before any enforcement |

The pipeline includes optional enrichment and unsupervised models. The combined tiers are `observe`, `investigate` and `block_candidate`.

## Setup

### Requirements
Use Python 3.10+ and pip.

```bash
pip install -r requirements.txt
```
For optional model dependencies, run the following.

```bash
pip install pyod scikit-learn
```

### Docker
Build and run inside Docker:

```bash
docker build -t ioc-triage .
docker run -it --rm -v $(pwd):/app ioc-triage \
    python scripts/ioc-triage.py --input data/samples/raw.ndjson --hours 72 -vv
```

## Sample run

```sh
python scripts/ioc-triage.py --input data/samples/raw.ndjson --hours 72 -vv
```

Review [the configuration](scripts/config.yaml) for filters, thresholds, model settings and enrichment paths. A historical sample can fall outside the selected time window.

For a separate example of how I assess related alerts, see [Two alerts at the same millisecond](https://maxhagl.github.io/suricata.html).
