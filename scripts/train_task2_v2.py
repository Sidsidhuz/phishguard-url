"""Train and evaluate Task 2 replacement candidates (task2-002) while preserving task2-001."""
import csv
import json
import sys
from pathlib import Path

import joblib
import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score
from sklearn.model_selection import GroupShuffleSplit

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "backend"))
from app.features import FEATURE_NAMES, extract_features  # noqa: E402
from app.task2 import explain  # noqa: E402
from scripts.prepare_task2_data import PROTECTED_PROBES, site_group  # noqa: E402


def metrics(y, prediction):
    tn, fp, fn, tp = confusion_matrix(y, prediction, labels=[0, 1]).ravel()
    return {
        "precision": float(precision_score(y, prediction, zero_division=0)),
        "recall": float(recall_score(y, prediction, zero_division=0)),
        "f1": float(f1_score(y, prediction, zero_division=0)),
        "confusion_matrix_tn_fp_fn_tp": [int(tn), int(fp), int(fn), int(tp)],
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "false_negative_rate": float(fn / (fn + tp)) if (fn + tp) else 0.0,
    }


def train():
    source = ROOT / "ml" / "data" / "processed" / "task2_urls.csv"
    indep_source = ROOT / "ml" / "data" / "processed" / "tranco_independent_benign.csv"
    if not source.exists() or not indep_source.exists():
        raise FileNotFoundError("Run python scripts/prepare_task2_data.py first")

    with source.open(encoding="utf-8", newline="") as f:
        rows = list(csv.DictReader(f))
    with indep_source.open(encoding="utf-8", newline="") as f:
        indep_urls = [r["url"] for r in csv.DictReader(f)]

    x = np.asarray([extract_features(row["url"], canonicalize_www=True) for row in rows], dtype=np.float32)
    y = np.asarray([int(row["phishing"]) for row in rows])
    groups = np.asarray([site_group(row["url"]) for row in rows])

    train_val, test = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=2026).split(x, y, groups))
    t, v = next(GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=2027).split(x[train_val], y[train_val], groups[train_val]))
    train_idx, val_idx = train_val[t], train_val[v]

    part_groups = [set(groups[idx]) for idx in (train_idx, val_idx, test)]
    indep_groups = {site_group(u) for u in indep_urls}
    assert not (part_groups[0] & part_groups[1] or part_groups[0] & part_groups[2] or part_groups[1] & part_groups[2])
    assert not ((part_groups[0] | part_groups[1] | part_groups[2]) & indep_groups)
    benign_train_val_groups = {groups[i] for i in np.concatenate([train_idx, val_idx]) if y[i] == 0}
    assert not (benign_train_val_groups & PROTECTED_PROBES)

    candidates = {
        "hist_gradient_boosting": HistGradientBoostingClassifier(max_iter=200, max_leaf_nodes=31, random_state=42),
        "extra_trees": ExtraTreesClassifier(n_estimators=120, max_depth=22, min_samples_leaf=3, n_jobs=-1, random_state=42),
    }

    results = {}
    selected = None
    for name, model in candidates.items():
        model.fit(x[train_idx], y[train_idx])
        probabilities = model.predict_proba(x[val_idx])[:, 1]
        choices = [(float(f1_score(y[val_idx], probabilities >= threshold)), float(round(threshold, 3)))
                   for threshold in np.arange(0.35, 0.66, 0.05)]
        _, threshold = max(choices)
        summary = metrics(y[val_idx], probabilities >= threshold)
        results[name] = {"threshold": threshold, "validation": summary}
        if selected is None or summary["f1"] > results[selected[0]]["validation"]["f1"]:
            selected = (name, model, threshold)

    name, model, threshold = selected
    bundle = {
        "model": model,
        "version": "task2-002",
        "feature_names": FEATURE_NAMES,
        "feature_medians": np.median(x[train_idx], axis=0).tolist(),
        "threshold": threshold,
        "canonicalize_www": True,
    }

    # Final held-out test evaluated once after candidate & threshold selection.
    test_prob = model.predict_proba(x[test])[:, 1]
    held_out = metrics(y[test], test_prob >= threshold)

    # Independent Tranco benign-domain evaluation suite (5,000 unseen domains).
    x_indep = np.asarray([extract_features(u, canonicalize_www=True) for u in indep_urls], dtype=np.float32)
    indep_prob = model.predict_proba(x_indep)[:, 1]
    indep_fp = int((indep_prob >= threshold).sum())
    indep_summary = {
        "total": len(indep_urls),
        "false_positives": indep_fp,
        "false_positive_rate": float(indep_fp / len(indep_urls)),
        "mean_risk": float(indep_prob.mean()),
        "max_risk": float(indep_prob.max()),
    }

    # Six previously misclassified benign domains (scored with explanations).
    probe_results = {}
    for dom in sorted(PROTECTED_PROBES):
        u = f"https://{dom}/"
        feats = extract_features(u, canonicalize_www=True)
        risk = float(model.predict_proba([feats])[0][1])
        probe_results[dom] = {
            "url": u,
            "verdict": "phishing" if risk >= threshold else "safe",
            "risk_score": risk,
            "reasons": explain(bundle, u, risk),
        }

    evaluation = {
        "version": "task2-002",
        "canonicalize_www": True,
        "dataset_rows": len(rows),
        "train_rows": len(train_idx),
        "validation_rows": len(val_idx),
        "test_rows": len(test),
        "grouping": "Approximate registrable domain; co/com/org/net/ac/gov second-level country suffixes handled",
        "group_overlap": 0,
        "selected": name,
        "candidates": results,
        "held_out_test": held_out,
        "independent_benign_suite": indep_summary,
        "six_domain_probes": probe_results,
        "sample_distribution": {
            part: {"phishing": int(y[idx].sum()), "benign": int(len(idx) - y[idx].sum())}
            for part, idx in (("train", train_idx), ("validation", val_idx), ("test", test))
        },
    }

    output = ROOT / "ml" / "artifacts"
    joblib.dump(bundle, output / "task2-002.joblib")
    (output / "task2_002_metrics.json").write_text(json.dumps(evaluation, indent=2), encoding="utf-8")
    print(json.dumps(evaluation, indent=2))
    return evaluation


if __name__ == "__main__":
    train()
