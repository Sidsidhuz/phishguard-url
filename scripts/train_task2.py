"""Train candidates and evaluate the selected model once on unseen domains."""
import csv
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "backend"))
from app.features import FEATURE_NAMES, extract_features  # noqa: E402


def site_group(url):
    """Conservative suffix approximation; known second-level country suffixes stay together."""
    host = urlsplit(url).hostname or ""
    labels = host.split(".")
    if len(labels) >= 3 and labels[-2] in ("co", "com", "org", "net", "ac", "gov") and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else host


def metrics(y, prediction):
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {"precision": float(precision_score(y, prediction, zero_division=0)),
            "recall": float(recall_score(y, prediction, zero_division=0)),
            "f1": float(f1_score(y, prediction, zero_division=0)),
            "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
            "false_positive_rate": float(fp / (fp + tn)),
            "false_negative_rate": float(fn / (fn + tp))}


def train():
    source = ROOT / "ml/data/processed/urls.csv"
    with source.open(encoding="utf-8", newline="") as stream:
        rows = list(csv.DictReader(stream))
    x = np.asarray([extract_features(row["url"]) for row in rows], dtype=np.float32)
    y = np.asarray([int(row["phishing"]) for row in rows])
    groups = np.asarray([site_group(row["url"]) for row in rows])
    train_val, test = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=2026).split(x, y, groups))
    t, v = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=2027).split(x[train_val], y[train_val], groups[train_val]))
    train_idx, val_idx = train_val[t], train_val[v]
    sets = [set(groups[idx]) for idx in (train_idx, val_idx, test)]
    assert not (sets[0] & sets[1] or sets[0] & sets[2] or sets[1] & sets[2])
    candidates = {
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=160, max_leaf_nodes=25, random_state=42),
        "extra_trees": ExtraTreesClassifier(n_estimators=120, max_depth=22, min_samples_leaf=3, n_jobs=-1, random_state=42),
    }
    results = {}
    selected = None
    for name, model in candidates.items():
        model.fit(x[train_idx], y[train_idx])
        probabilities = model.predict_proba(x[val_idx])[:, 1]
        choices = [(float(f1_score(y[val_idx], probabilities >= threshold)), threshold) for threshold in np.arange(.35, .66, .05)]
        _, threshold = max(choices)
        summary = metrics(y[val_idx], probabilities >= threshold)
        results[name] = {"threshold": float(round(threshold, 3)), "validation": summary}
        if selected is None or summary["f1"] > results[selected[0]]["validation"]["f1"]:
            selected = (name, model, float(threshold))
    name, model, threshold = selected
    # Final test evaluated only after candidate and threshold selection.
    test_prob = model.predict_proba(x[test])[:, 1]
    evaluation = {"dataset_rows": len(rows), "train_rows": len(train_idx), "validation_rows": len(val_idx),
                  "test_rows": len(test), "grouping": "Approximate registrable domain; co/com/org/net/ac/gov second-level country suffixes handled",
                  "group_overlap": 0, "selected": name, "candidates": results,
                  "held_out_test": metrics(y[test], test_prob >= threshold),
                  "sample_distribution": {part: {"phishing": int(y[idx].sum()), "benign": int(len(idx) - y[idx].sum())}
                                          for part, idx in (("train", train_idx), ("validation", val_idx), ("test", test))}}
    output = ROOT / "ml/artifacts"
    bundle = {"model": model, "version": "task2-001", "feature_names": FEATURE_NAMES,
              "feature_medians": np.median(x[train_idx], axis=0).tolist(), "threshold": threshold}
    joblib.dump(bundle, output / "task2-001.joblib")
    (output / "task2_metrics.json").write_text(json.dumps(evaluation, indent=2), encoding="utf-8")
    print(json.dumps(evaluation, indent=2))
    return evaluation


if __name__ == "__main__":
    train()
