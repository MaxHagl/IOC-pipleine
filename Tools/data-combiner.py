#!/usr/bin/env python3
"""
Merge many Kibana Dev Tools search responses (JSON) into one NDJSON file.

- Scans a folder (default: exports/) for *.json
- Extracts .hits.hits[]._source
- De-duplicates by ES _id + @timestamp (if available)
- Writes data/samples/raw.ndjson
"""
import argparse, json, pathlib, sys
from datetime import datetime
import orjson

def iter_sources(path: pathlib.Path):
    with path.open("rb") as f:
        try:
            doc = orjson.loads(f.read())
        except Exception as e:
            sys.stderr.write(f"[warn] skip {path.name}: {e}\n")
            return
    hits = doc.get("hits", {}).get("hits", [])
    for h in hits:
        src = h.get("_source")
        if src is not None:
            yield h.get("_id"), src

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--in-dir", default="data/samples", help="folder with Kibana response JSON files")
    ap.add_argument("--out", default="data/samples/raw.ndjson", help="output NDJSON path")
    args = ap.parse_args()

    in_dir = pathlib.Path(args.in_dir)
    out = pathlib.Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)

    files = sorted(in_dir.glob("*.json"))
    if not files:
        print(f"[err] no JSON files in {in_dir}/")
        sys.exit(1)

    seen = set()  # (_id, ts) tuples to avoid duplicates
    n_in, n_out = 0, 0

    with out.open("wb") as fout:
        for p in files:
            for esid, src in iter_sources(p):
                n_in += 1
                ts = src.get("@timestamp")
                key = (esid, ts) if esid else (orjson.dumps(src), None)
                if key in seen:
                    continue
                seen.add(key)
                fout.write(orjson.dumps(src))
                fout.write(b"\n")
    print(f"[ok] wrote {n_out or len(seen)} unique lines to {out} from {n_in} inputs across {len(files)} files")

if __name__ == "__main__":
    main()
