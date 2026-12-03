# CEHPOINT Phishing Link Checker — Task 1 foundation

This repository is under development. Task 1 prepares the UCI PhiUSIIL research dataset, trains a URL-only baseline, initializes seven database tables, and exposes `POST /api/v1/check`. The classifier checks the URL string only; it never opens the supplied site. A model score is a research estimate, not a safety guarantee.

For PyCharm, open the project-level `run.py` and press `Ctrl+Shift+F10`. This starts the backend on `http://127.0.0.1:8010` without creating a separate run configuration.

Task 2 candidate: `python scripts/train_task2.py` compares two URL-only classifiers on domain-separated splits. Its metrics are in `ml/artifacts/task2_metrics.json`. The candidate is deliberately inactive because known benign homepages are false positives. To inspect it locally, set `MODEL_PATH` to the absolute `ml/artifacts/task2-001.joblib` path in the PyCharm run configuration. Set a strong `ADMIN_API_KEY` environment variable to use `PUT /api/v1/admin/list-entry` and `DELETE /api/v1/admin/list-entry/{kind}/{host}` through the `X-Admin-Key` header. Do not expose this local API on a public network; staff authentication is a later milestone.

## Local setup (PowerShell)

From the repository root:

```powershell
python -m pip install -r backend/requirements.txt
```

Download the official [UCI PhiUSIIL ZIP](https://archive.ics.uci.edu/dataset/967/phiusiil+phishing+url+dataset) to `ml/data/raw/phiusiil.zip`. The dataset is CC BY 4.0; credit Prasad and Chandra (2024), UCI dataset 967. Do not visit any phishing URLs in its CSV.

```powershell
python scripts/prepare_data.py
python scripts/train_baseline.py
python -m pytest backend/tests -q
python -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
```

In another PowerShell window:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8000/api/v1/check -Method Post -ContentType 'application/json' -Body '{"url":"https://example.com"}'
```

On this Windows machine, double-click `start_server.cmd` for a visible and diagnosable launcher. It uses port 8010 to avoid a pre-existing local port-8000 conflict. Keep its window open, then visit `http://127.0.0.1:8010/docs`. Press `Ctrl+C` in the launcher window to stop the API. `run_server.pyw` is the optional windowless launcher.

`ml/data/processed/provenance.json` records a ZIP hash and actual cleaned row counts. `ml/artifacts/baseline_metrics.json` records measured diagnostic metrics. Raw data, processed URLs, database and model artifacts are excluded from Git. Do not distribute the URL data without checking source terms and privacy considerations.

Task 2 will strengthen evaluation and explanations; Task 3 will add the extension and console; Task 4 will add authentication, hardening and packaging. Task 1 API is for local testing only and must not be exposed publicly.
