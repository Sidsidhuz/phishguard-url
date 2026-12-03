# Task 2 — Final model and explanations (pre-assessment draft)

Official report date: 10 December 2026. Work performed: 4 December 2026.

## Implemented

- Added brand edit-distance lookalike, TLD length, encoded-sequence, and hostname digit-ratio URL features. Feature extraction remains URL-only and makes no network request.
- Trained HistGradientBoosting and ExtraTrees candidates using disjoint approximate registrable-domain groups for train, validation and test.
- Selected the model and threshold on validation only, then evaluated the chosen model once on the held-out test partition.
- Serialized `ml/artifacts/task2-001.joblib` and `task2_metrics.json`.
- Added model perturbation explanations: each feature is replaced with its training median and the change in predicted risk is measured. Text is shown only for positive changes above 0.03; this is a local model explanation, not a causal claim.
- Added exact-host and optional subdomain allow/block lists in SQLite, with allow precedence, admin-key guarded update/delete endpoints, bounded five-minute cache, and invalidation after list changes. Every check still writes a verdict record.

## Actual evaluation

| Measure | Result |
| --- | ---: |
| Dataset | 234,669 URLs |
| Training | 150,127 |
| Validation | 40,098 |
| Held-out test | 44,444 |
| Selected candidate | HistGradientBoosting |
| Validation-selected threshold | 0.35 |
| Held-out precision | 0.964116 |
| Held-out recall | 0.967383 |
| Held-out F1 | 0.965747 |
| Confusion matrix TN / FP / FN / TP | 26,403 / 627 / 568 / 16,846 |
| False-positive rate | 0.023196 |
| False-negative rate | 0.032617 |

The numeric F1 target of 0.92 is met. Validation F1 was 0.947564 for HistGradientBoosting and 0.942137 for ExtraTrees. Group overlap across partitions was zero under the documented grouping approximation.

## Practical failure and status

Manual unseen benign probes for `google.com`, `microsoft.com`, `wikipedia.org`, `openai.com`, `github.com`, and `example.com` all received phishing probabilities above 0.9999. Those bare domains were absent from the supplied PhiUSIIL data. A high aggregate F1 therefore does not establish acceptable real-world false positives. This candidate is **not activated**; the default path still loads `baseline.joblib`. Both models exhibit this weakness. A separately sourced and licensed benign top-sites dataset is needed for the next iteration, with a fresh domain-disjoint evaluation. Do not present the candidate as production ready.

No report was submitted to CEHPOINT. Reverify on 10 December and update this draft with that day's actual checks.
