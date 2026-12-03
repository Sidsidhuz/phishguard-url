# Task 1 — Data and baseline

Official reporting date: 9 December 2026. Preparation began 3 December 2026.

## Objective and status

Build the foundation for a phishing URL checker with real-source data preparation, a baseline classifier, database schema and a local REST API. **In progress:** the UCI dataset download is pending, so baseline training and a real prediction are not yet verified.

## Implemented

- `scripts/prepare_data.py` accepts the official UCI PhiUSIIL ZIP, reads only `URL` and `label`, maps UCI `0` to phishing, normalizes URLs, removes duplicates and conflicting labels, records SHA-256 and actual counts, and emits `ml/data/processed/urls.csv`.
- `scripts/train_baseline.py` extracts deterministic URL-only lexical features, splits by exact hostname with seed 42, trains HistGradientBoosting, serializes the model and writes actual diagnostic metrics. It will run only when real data is present.
- Seven SQLAlchemy tables: URLs, verdicts, users, list entries, false-positive reports, model versions and evaluation metrics, with keys, relationships, uniqueness constraints and indexes.
- FastAPI `/health` and `POST /api/v1/check`; model probabilities drive risk scores. Without a model, the check returns HTTP 503. Requests are validated and no URL is fetched.
- README setup and project checklist.

## Source choice and restrictions

UCI PhiUSIIL dataset 967: Prasad and Chandra (2024), CC BY 4.0, https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset. The publisher reports 235,795 rows (134,850 legitimate and 100,945 phishing). These are publisher counts, **not** local ingested counts. The benign URLs within this labelled dataset are an alternative to a separately sourced top-sites list. Its distribution and age may not represent real company traffic. No live phishing site was visited. OpenPhish was excluded because its free feed terms prohibit organizational product development without written permission.

## Commands executed and observed results

- `python --version`: Python 3.13.1.
- `python -m pytest backend/tests -q`: 11 passed (pre-dataset tests, including a small synthetic preprocessing test fixture), 3 December 2026. The fixture is used only to test code behavior, not model training or performance.
- `python -c "from backend.app.database import init_db; ..."`: schema initialized in SQLite.
- Attempted official ZIP download through Python `requests`: DNS resolution failed in execution sandbox.
- Attempted browser download of UCI ZIP: timed out.
- Attempted localhost HTTP call to `127.0.0.1:8765`: socket permission denied (WinError 10013). The API's real HTTP startup and prediction remain unverified in this sandbox.

## Problems and resolution

Pytest's default temporary directory was denied by the sandbox; schema tests now use in-memory SQLite. TestClient and asyncio stalled because local socket creation is prohibited; endpoint logic is checked directly. The live HTTP check must be repeated outside this sandbox.

## Remaining Task 1 work

1. Place the official ZIP at `ml/data/raw/phiusiil.zip`.
2. Run preparation and record actual sample counts, SHA-256 and data quality issues.
3. Train the baseline, inspect computed metrics and model artifact.
4. Verify a real HTTP API request on a terminal that permits localhost sockets; record response and database persistence.
5. Update this report with those observations before declaring Task 1 complete.

This is a preparation report. It must be updated with checks actually performed on 9 December before portal submission.
