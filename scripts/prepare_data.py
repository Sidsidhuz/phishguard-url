"""Prepare only the raw URL and label columns from UCI PhiUSIIL.

Run from repository root: python scripts/prepare_data.py
No website URLs from the dataset are opened or fetched.
"""
import csv
import hashlib
import json
import zipfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.features import normalize_url  # noqa: E402

RAW = ROOT / "ml" / "data" / "raw" / "phiusiil.zip"
OUT = ROOT / "ml" / "data" / "processed"


def prepare(raw=RAW, out=OUT):
    if not raw.exists():
        raise FileNotFoundError(f"Place the official UCI ZIP at {raw}")
    out.mkdir(parents=True, exist_ok=True)
    seen = {}
    counts = Counter()
    with zipfile.ZipFile(raw) as archive:
        members = [name for name in archive.namelist() if name.lower().endswith(".csv")]
        if len(members) != 1:
            raise ValueError("Expected exactly one CSV in the official ZIP")
        import io
        with archive.open(members[0]) as stream, io.TextIOWrapper(stream, encoding="utf-8-sig", newline="", errors="replace") as text:
            reader = csv.DictReader(text)
            if not reader.fieldnames or not {"URL", "label"}.issubset(reader.fieldnames):
                raise ValueError("Expected URL and label columns")
            for row in reader:
                counts["raw_rows"] += 1
                try:
                    url = normalize_url(row["URL"])
                    if row["label"] not in ("0", "1"):
                        raise ValueError("Invalid label")
                    label = 1 if row["label"] == "0" else 0
                except (ValueError, TypeError):
                    counts["invalid_rows"] += 1
                    continue
                if url in seen:
                    if seen[url] != label:
                        seen[url] = -1
                        counts["conflicting_duplicates"] += 1
                    else:
                        counts["duplicate_rows"] += 1
                    continue
                seen[url] = label
    valid = sorted((url, label) for url, label in seen.items() if label >= 0)
    counts["conflicting_urls_removed"] = sum(label < 0 for label in seen.values())
    counts["prepared_rows"] = len(valid)
    counts["phishing"] = sum(label for _, label in valid)
    counts["benign"] = len(valid) - counts["phishing"]
    if min(counts["phishing"], counts["benign"]) < 2:
        raise ValueError("At least two samples in each class are needed")
    with (out / "urls.csv").open("w", encoding="utf-8", newline="") as dest:
        writer = csv.writer(dest)
        writer.writerow(["url", "phishing"])
        writer.writerows(valid)
    info = {"source": "UCI PhiUSIIL, dataset 967, CC BY 4.0", "source_url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset", "retrieved_at": datetime.now(timezone.utc).isoformat(), "zip_sha256": hashlib.sha256(raw.read_bytes()).hexdigest(), "counts": dict(counts), "normalization": "lowercase IDNA host and scheme, strip fragment and default port, ensure slash; remove canonical duplicates and conflicting labels"}
    (out / "provenance.json").write_text(json.dumps(info, indent=2), encoding="utf-8")
    print(json.dumps(info, indent=2))
    return info


if __name__ == "__main__":
    prepare()
