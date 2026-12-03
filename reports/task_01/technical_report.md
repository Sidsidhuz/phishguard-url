# Task 1 — Data and baseline

Official reporting date: 9 December 2026. Preparatory implementation date: 3 December 2026.

## Objective and status

Build the foundation for a phishing URL checker with reproducible real-source data preparation, a baseline classifier, database schema and a local REST API. The Task 1 implementation, dataset processing, model training and direct application integration are complete. A live localhost HTTP request remains unverified because the managed execution environment blocks local sockets; it must be rechecked on the official reporting day from a normal PowerShell terminal.

## Data acquisition and preparation

- Dataset: UCI PhiUSIIL Phishing URL Dataset, dataset 967, Prasad and Chandra (2024).
- Source: https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset
- License: CC BY 4.0; attribution is required.
- Retrieved locally: 3 December 2026.
- ZIP SHA-256: `0a639fd03aea6308c5b1c10c92aa23c2ce1505447a9137271865cd0badc9a59a`.
- Raw rows: 235,795.
- Prepared rows: 234,669 — 99,820 phishing and 134,849 benign.
- Cleaning: 1,106 duplicate rows removed, 18 invalid URLs rejected, and one canonical URL with conflicting labels removed.
- Normalization: lowercase IDNA host and scheme, default-port removal, fragment removal and a normalized path.
- Label mapping: UCI label `0` becomes phishing `1`; UCI label `1` becomes benign `0` internally.

The labelled benign URLs in PhiUSIIL are the documented alternative to a separate top-sites source for this baseline. Their distribution and age may not represent current company traffic. The process reads URL strings only and never visits dataset websites. OpenPhish was excluded because its free feed terms restrict organizational product development without written permission.

## Implemented components

- `scripts/prepare_data.py`: reproducible ZIP validation, normalization, label preparation, deduplication, conflict removal, SHA-256 provenance and actual count reporting.
- `scripts/train_baseline.py`: 17 deterministic lexical features, hostname-grouped 80/20 split with seed 42, HistGradientBoosting training, metric calculation and artifact serialization.
- `ml/artifacts/baseline.joblib`: model `baseline-001`, 194,084 bytes, SHA-256 `afa5fa14b30065e88510923e48b23f4dce77b8079af58e03c7abe13bec0d507e`.
- Seven SQLAlchemy tables: URLs, verdicts, users, allow/block list entries, false-positive reports, model versions and evaluation metrics.
- FastAPI `/health` and `POST /api/v1/check`. Model probabilities produce risk scores; invalid inputs are rejected; requests do not fetch or resolve the submitted URL. A missing artifact produces HTTP 503.
- Prediction logging stores normalized URL, hostname, verdict, score, reasons and model version in SQLite.

## Baseline evaluation

The split groups rows by exact hostname, preventing the same hostname from appearing in both partitions.

| Metric | Measured value |
| --- | ---: |
| Training rows | 188,413 |
| Test rows | 46,256 |
| Precision | 0.983923 |
| Recall | 0.936524 |
| F1 | 0.959639 |
| True negatives | 26,550 |
| False positives | 297 |
| False negatives | 1,232 |
| True positives | 18,177 |

These are baseline diagnostic results, not the final Task 2 held-out evaluation. Manual checks revealed a distribution weakness: several familiar bare homepages, including `example.com`, `google.com`, `microsoft.com`, `wikipedia.org`, `openai.com` and `github.com`, received very high phishing scores. The aggregate test score therefore must not be treated as production readiness. Task 2 needs better benign coverage, model comparison, threshold selection using validation data and an untouched final test set.

## Verification performed

- Official ZIP processed and provenance file generated.
- Baseline trained and serialized.
- Artifact loaded successfully by the application.
- A real application call for `https://example.com` returned model version `baseline-001`, risk score `0.999808` and a phishing verdict. This is a verified false positive and is documented above.
- A synthetic, non-routable suspicious URL using reserved address `192.0.2.10` produced a phishing response with IP-address and account-word reasons; no network visit occurred.
- Direct integration created URL and verdict rows in SQLite.
- `python -m pytest backend/tests -q`: 12 passed in 5.28 seconds.

## Problems and resolutions

- Automated download failed due sandbox DNS restrictions; the official ZIP was downloaded manually and its hash was recorded.
- Pytest's default temporary directory was denied; schema tests use in-memory SQLite.
- The initial response could return a phishing verdict alongside “No strong suspicious patterns.” The response logic was corrected so a positive baseline verdict receives model-based wording when no handcrafted lexical reason exists.
- The managed environment denies local sockets with WinError 10013. Therefore, HTTP transport startup is still unverified even though model loading, validation, endpoint logic and database persistence pass directly.
- A standard-library socket probe subsequently confirmed that a server can listen inside the managed network namespace, while the right-side browser remains outside it and receives `ERR_CONNECTION_REFUSED`. A corrected windowless Windows launcher is included as `run_server.pyw` for verification from the normal Windows session.

## Official-day action

On 9 December, run the documented PowerShell startup and call `/health` and `/api/v1/check`. Add that day's actual output and any fixes to this report before portal submission. This preparation report must not be submitted unchanged as if all work occurred on 9 December.
