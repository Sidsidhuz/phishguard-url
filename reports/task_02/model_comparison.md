# Task 2 — Model Comparison (`baseline-001`, `task2-001`, `task2-002`)

Evaluation date: 4 December 2026. Official Task 2 report date: 10 December 2026.

## Preserved Artifacts

| Model Version | Artifact Path | Training Data | `www.` Canonicalized | Status |
| --- | --- | --- | --- | --- |
| `baseline-001` | `ml/artifacts/baseline.joblib` | PhiUSIIL (`234,669` URLs) | No | Active default (legacy Task 1) |
| `task2-001` | `ml/artifacts/task2-001.joblib` | PhiUSIIL (`234,669` URLs) | No | Inactive candidate (preserved) |
| `task2-002` | `ml/artifacts/task2-002.joblib` | PhiUSIIL + Mendeley (`10.17632/vfszbj9b36.1`) + Tranco (`94LZ2`) (`718,372` URLs) | Yes | Inactive replacement candidate (pending sign-off) |

## Held-Out Test & Independent Benign-Suite Metrics

| Metric | `baseline-001` | `task2-001` | `task2-002` |
| --- | ---: | ---: | ---: |
| Algorithm | `HistGradientBoosting` | `HistGradientBoosting` | `HistGradientBoosting` |
| Split method | Exact hostname 80/20 | Registrable-domain 64/16/20 | Registrable-domain 64/16/20 |
| Validation-selected threshold | `0.50` (fixed) | `0.35` | `0.65` |
| Held-out test rows | `46,256` | `44,444` | `139,271` |
| Held-out Precision | `0.9839` | `0.9641` | `0.9584` |
| Held-out Recall | `0.9365` | `0.9674` | `0.9049` |
| **Held-out F1 (target ≥ 0.92)** | **`0.9596`** | **`0.9657`** | **`0.9309`** |
| Held-out Confusion Matrix `(TN / FP / FN / TP)` | `26,550 / 297 / 1,232 / 18,177` | `26,403 / 627 / 568 / 16,846` | `102,617 / 1,384 / 3,355 / 31,915` |
| Held-out False-Positive Rate | `0.0111` | `0.0232` | `0.0133` |
| Held-out False-Negative Rate | `0.0635` | `0.0326` | `0.0951` |
| **Independent Tranco 5,000 bare-domain FP** | **`4,610 / 5,000` (`92.20%`)** | **`4,624 / 5,000` (`92.48%`)** | **`5 / 5,000` (`0.10%`)** |

## Six Previously Misclassified Benign Domains (Unseen in Training/Validation)

All six domains were excluded from Mendeley/Tranco benign additions and are not in any allow-list:

| Domain URL | `task2-001` Score (Verdict) | `task2-002` Score (Verdict) | `task2-002` Explanation |
| --- | ---: | ---: | --- |
| `https://google.com/` | `0.9999` (phishing) | `0.0155` (safe) | The trained model found no strong URL-only evidence of phishing. |
| `https://microsoft.com/` | `0.9999` (phishing) | `0.0124` (safe) | The trained model found no strong URL-only evidence of phishing. |
| `https://wikipedia.org/` | `0.9999` (phishing) | `0.0104` (safe) | The trained model found no strong URL-only evidence of phishing. |
| `https://openai.com/` | `1.0000` (phishing) | `0.0111` (safe) | The trained model found no strong URL-only evidence of phishing. |
| `https://github.com/` | `0.9999` (phishing) | `0.0111` (safe) | The trained model found no strong URL-only evidence of phishing. |
| `https://example.com/` | `0.9999` (phishing) | `0.0113` (safe) | The trained model found no strong URL-only evidence of phishing. |

## Additional Real-World URL Probes (`task2-002`)

| Probe | Category | `task2-001` | `task2-002` |
| --- | --- | ---: | ---: |
| `https://en.wikipedia.org/wiki/Phishing` | Benign path + subdomain | `0.9998` (phishing) | `0.1434` (safe) |
| `https://github.com/torvalds/linux` | Benign path on bare domain | `1.0000` (phishing) | `0.0089` (safe) |
| `https://www.microsoft.com/en-us/` | Benign `www.` + path | `0.9999` (phishing) | `0.1470` (safe) |
| `https://google.com/search?q=python` | Benign query on bare domain | `1.0000` (phishing) | `0.0277` (safe) |
| `http://example.com/` | Unencrypted HTTP benign | `1.0000` (phishing) | `1.0000` (phishing — `https == 0` limitation) |
