"""URL-only baseline; site-host-disjoint split prevents repeated host leakage."""
import csv
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from sklearn.ensemble import HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.features import FEATURE_NAMES, extract_features  # noqa: E402


def train():
    source = ROOT / "ml" / "data" / "processed" / "urls.csv"
    if not source.exists():
        raise FileNotFoundError("Run python scripts/prepare_data.py first")
    with source.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    x = np.asarray([extract_features(r["url"]) for r in rows], dtype=float)
    y = np.asarray([int(r["phishing"]) for r in rows])
    groups = np.asarray([urlsplit(r["url"]).hostname for r in rows])
    train_idx, test_idx = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42).split(x, y, groups))
    if len(set(groups[train_idx]) & set(groups[test_idx])) != 0:
        raise RuntimeError("Host overlap between training and test")
    if len(set(y[train_idx])) < 2 or len(set(y[test_idx])) < 2:
        raise ValueError("Both classes must occur in both splits")
    model = HistGradientBoostingClassifier(max_iter=100, max_leaf_nodes=15, random_state=42)
    model.fit(x[train_idx], y[train_idx])
    pred = model.predict(x[test_idx])
    metrics = {"training_rows": len(train_idx), "test_rows": len(test_idx), "training_classes": dict(Counter(map(str, y[train_idx]))), "test_classes": dict(Counter(map(str, y[test_idx]))), "precision": precision_score(y[test_idx], pred, zero_division=0), "recall": recall_score(y[test_idx], pred, zero_division=0), "f1": f1_score(y[test_idx], pred, zero_division=0), "confusion_matrix_tn_fp_fn_tp": confusion_matrix(y[test_idx], pred, labels=[0, 1]).ravel().tolist(), "split": "GroupShuffleSplit by exact URL hostname, seed 42, 80/20", "note": "Baseline diagnostic only; final held-out test design and model selection belong to Task 2"}
    target = ROOT / "ml" / "artifacts"
    target.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "version": "baseline-001", "feature_names": FEATURE_NAMES, "threshold": 0.5}, target / "baseline.joblib")
    (target / "baseline_metrics.json").write_text(json.dumps(metrics, indent=2), encoding="utf-8")
    print(json.dumps(metrics, indent=2))
    return metrics


if __name__ == "__main__":
    train()
