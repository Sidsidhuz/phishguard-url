# Task 1 test evidence — 3 December 2026

| Check | Actual result |
| --- | --- |
| Official ZIP validation and ingestion | Passed; 235,795 rows read |
| Normalization, invalid handling and deduplication | Passed; 234,669 rows retained |
| Prepared class distribution | 99,820 phishing; 134,849 benign |
| Hostname overlap between train and test | Zero, enforced by training command |
| Model artifact creation and loading | Passed; `baseline-001`, 194,084 bytes |
| Baseline precision / recall / F1 | 0.983923 / 0.936524 / 0.959639 |
| Confusion matrix TN / FP / FN / TP | 26,550 / 297 / 1,232 / 18,177 |
| URL validation tests | Passed |
| Seven-table SQLite schema test | Passed |
| Prediction persistence integration | Passed |
| Missing-model response logic | Passed |
| Full automated suite | **12 passed in 5.28 seconds** |
| Live HTTP startup and request | Unverified; sandbox blocks local sockets with WinError 10013 |

Manual generalization probes identified severe false positives on several familiar bare homepages. This is retained as evidence that the Task 1 model is a baseline and requires Task 2 improvement.
