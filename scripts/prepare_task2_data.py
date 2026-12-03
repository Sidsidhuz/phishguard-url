"""Prepare multi-source Task 2 dataset with documented provenance and unseen probe isolation.

Sources:
1. UCI PhiUSIIL (CC BY 4.0) via ml/data/processed/urls.csv
2. Mendeley Phishing URL Dataset DOI 10.17632/vfszbj9b36.1 (CC BY 4.0)
3. Tranco Top-1M List ID 94LZ2 (https://tranco-list.eu/list/94LZ2)

No website URLs are fetched or visited.
"""
import csv
import hashlib
import json
import random
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.features import normalize_url  # noqa: E402

PROTECTED_PROBES = frozenset({
    "google.com", "microsoft.com", "wikipedia.org",
    "openai.com", "github.com", "example.com",
})


def site_group(url: str) -> str:
    """Conservative suffix approximation; known second-level country suffixes stay together."""
    host = urlsplit(url).hostname or ""
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "ac", "gov") and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def prepare(tranco_train_n: int = 50000, tranco_indep_n: int = 5000, seed: int = 2026):
    phi_csv = ROOT / "ml" / "data" / "processed" / "urls.csv"
    mendeley_csv = ROOT / "ml" / "data" / "raw" / "mendeley_vfszbj9b36_urls.csv"
    tranco_csv = ROOT / "ml" / "data" / "raw" / "tranco_94LZ2.csv"
    tranco_meta_path = ROOT / "ml" / "data" / "raw" / "tranco_94LZ2_meta.json"
    out_dir = ROOT / "ml" / "data" / "processed"

    for p in (phi_csv, mendeley_csv, tranco_csv):
        if not p.exists():
            raise FileNotFoundError(f"Missing required input dataset: {p}")

    seen: dict[str, int] = {}
    counts = Counter()

    with phi_csv.open(encoding="utf-8", newline="") as f:
        for row in csv.DictReader(f):
            u = row["url"]
            lbl = int(row["phishing"])
            seen[u] = lbl
            counts["phiusiil_rows"] += 1

    with mendeley_csv.open(encoding="utf-8", errors="replace", newline="") as f:
        for row in csv.DictReader(f):
            kind = row.get("type")
            if kind not in ("legitimate", "phishing"):
                counts["mendeley_unknown_type"] += 1
                continue
            lbl = 0 if kind == "legitimate" else 1
            try:
                u = normalize_url(row["url"])
            except ValueError:
                counts["mendeley_invalid"] += 1
                continue
            if lbl == 0 and site_group(u) in PROTECTED_PROBES:
                counts["mendeley_protected_probe_skipped"] += 1
                continue
            if u in seen:
                if seen[u] != lbl:
                    seen[u] = -1
                    counts["cross_source_conflicts"] += 1
                else:
                    counts["mendeley_duplicates"] += 1
            else:
                seen[u] = lbl
                counts["mendeley_added"] += 1

    existing_groups = {site_group(u) for u, lbl in seen.items() if lbl >= 0}
    tranco_candidates = []
    with tranco_csv.open(encoding="utf-8") as f:
        for rank_idx, line in enumerate(f):
            if rank_idx >= 150000:
                break
            if "," not in line:
                continue
            _, dom = line.strip().split(",", 1)
            try:
                u = normalize_url(f"https://{dom}/")
            except ValueError:
                continue
            grp = site_group(u)
            if grp in PROTECTED_PROBES or grp in existing_groups:
                continue
            existing_groups.add(grp)
            tranco_candidates.append(u)

    rng = random.Random(seed)
    rng.shuffle(tranco_candidates)
    if len(tranco_candidates) < tranco_train_n + tranco_indep_n:
        raise RuntimeError("Insufficient disjoint Tranco candidates")

    tranco_train_urls = sorted(tranco_candidates[:tranco_train_n])
    tranco_indep_urls = sorted(tranco_candidates[tranco_train_n:tranco_train_n + tranco_indep_n])

    for u in tranco_train_urls:
        seen[u] = 0
    counts["tranco_train_added"] = len(tranco_train_urls)
    counts["tranco_independent_eval"] = len(tranco_indep_urls)

    valid = sorted((u, lbl) for u, lbl in seen.items() if lbl >= 0)
    counts["conflicts_removed"] = sum(lbl < 0 for lbl in seen.values())
    counts["prepared_rows"] = len(valid)
    counts["phishing"] = sum(lbl for _, lbl in valid)
    counts["benign"] = len(valid) - counts["phishing"]

    out_dir.mkdir(parents=True, exist_ok=True)
    with (out_dir / "task2_urls.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url", "phishing"])
        w.writerows(valid)

    with (out_dir / "tranco_independent_benign.csv").open("w", encoding="utf-8", newline="") as f:
        w = csv.writer(f)
        w.writerow(["url"])
        w.writerows([[u] for u in tranco_indep_urls])

    tranco_meta = json.loads(tranco_meta_path.read_text(encoding="utf-8")) if tranco_meta_path.exists() else {}
    provenance = {
        "prepared_at": datetime.now(timezone.utc).isoformat(),
        "sources": [
            {
                "name": "UCI PhiUSIIL Phishing URL Dataset",
                "license": "CC BY 4.0",
                "citation": "Prasad and Chandra (2024), UCI dataset 967",
                "url": "https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset",
                "file": "ml/data/processed/urls.csv",
            },
            {
                "name": "Mendeley Phishing URL Dataset",
                "license": "CC BY 4.0",
                "citation": "Kaitholikkal and Arthi (2024), DOI 10.17632/vfszbj9b36.1",
                "url": "https://data.mendeley.com/datasets/vfszbj9b36",
                "file": "ml/data/raw/mendeley_vfszbj9b36_urls.csv",
                "sha256": _sha256(mendeley_csv),
            },
            {
                "name": "Tranco Top-1M Domain List (List ID 94LZ2)",
                "license": "Open research data (citation required: Le Pochat et al., NDSS 2019, DOI 10.14722/ndss.2019.23386)",
                "list_id": tranco_meta.get("list_id", "94LZ2"),
                "created_on": tranco_meta.get("created_on"),
                "url": "https://tranco-list.eu/list/94LZ2",
                "file": "ml/data/raw/tranco_94LZ2.csv",
                "sha256": _sha256(tranco_csv),
                "caveat": "Only apex root homepages (https://<domain>/) for non-phishing domains are sampled; subdomains and arbitrary paths on popular domains are not assumed benign.",
            },
        ],
        "protected_unseen_probes": sorted(PROTECTED_PROBES),
        "counts": dict(counts),
    }
    (out_dir / "task2_provenance.json").write_text(json.dumps(provenance, indent=2), encoding="utf-8")
    print(json.dumps(provenance, indent=2))
    return provenance


if __name__ == "__main__":
    prepare()
