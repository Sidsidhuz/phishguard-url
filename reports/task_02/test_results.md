# Task 2 Verification — 4 December 2026

Official Task 2 report date: 10 December 2026. Work and verification performed: 4 December 2026.

## Data Preparation & Model Training

- `python scripts/prepare_task2_data.py`: succeeded; prepared `718,372` canonical, conflict-free URLs (`515,139` benign, `203,233` phishing) from UCI PhiUSIIL (`234,669`), Mendeley `10.17632/vfszbj9b36.1` (`433,703` added), and Tranco `94LZ2` (`50,000` added), plus `5,000` disjoint independent Tranco domains in `ml/data/processed/tranco_independent_benign.csv`. `13,627` benign Mendeley rows on the 6 probe domains were excluded to keep those domains unseen.
- `python scripts/train_task2_v2.py`: succeeded; zero registrable-domain group overlap across train (`461,482`), validation (`117,619`), held-out test (`139,271`), and independent Tranco suite (`5,000`). Selected `HistGradientBoosting` at validation threshold `0.65`; held-out test F1 = `0.9309`, precision = `0.9584`, recall = `0.9049`, FPR = `0.0133`, FNR = `0.0951`.
- Independent Tranco 5,000-domain suite: `5 / 5,000` false positives (`0.10%` FPR) on `task2-002`, compared to `4,624 / 5,000` (`92.48%`) on `task2-001` and `4,610 / 5,000` (`92.20%`) on `baseline-001`.

## Automated Unit & Regression Tests

- `python -m pytest backend/tests -q`: **18 passed in 4.69 s**.
  - Covers URL validation/normalization, `www.` canonicalization determinism and `canonicalize_www=False` backward compatibility, brand lookalike detection, directional perturbation explanations (`test_explain_respects_feature_direction`), SQLite 7-table schema, model loading/persistence, cache reuse/invalidation, admin key auth (`403` vs `200`), allow/block precedence, and regression verification of all 6 benign bare domains against `task2-002.joblib`.

## Live FastAPI HTTP Integration Testing (`uvicorn` on `127.0.0.1:8019` with `task2-002.joblib`)

- `GET /health`: `200`, `{"status": "ok", "model_loaded": true}`.
- `POST /api/v1/check` — legitimate bare and complete URLs:
  - All 6 probe bare domains (`google.com`, `microsoft.com`, `wikipedia.org`, `openai.com`, `github.com`, `example.com`) returned `200`, `verdict="safe"`, risk `0.0104–0.0155`, `model_version="task2-002"`.
  - `https://www.google.com/`, `https://en.wikipedia.org/wiki/Phishing`, `https://github.com/torvalds/linux`, `https://www.microsoft.com/en-us/`, and `https://google.com/search?q=python` all returned `200`, `verdict="safe"`, risk `0.0089–0.1470`.
  - `http://example.com` returned `200`, `verdict="phishing"` (`0.999984`) with directional reason `"The link uses unencrypted HTTP instead of HTTPS."` (known remaining limitation).
- `POST /api/v1/check` — 10 held-out test phishing URLs (never visited): `9 / 10` returned `verdict="phishing"` (`0.9988–0.999995`), `1 / 10` (`https://04215455.xyz/vmjddusx/third/7`) scored `0.2715` (`safe`, false negative).
- `POST /api/v1/check` — invalid, malformed, and scheme-less inputs (`"google.com"`, `""`, `"javascript:alert(1)"`, `"https://user:pass@example.com"`, `"https://example.com/a b"`, `"http://example.com:bad"`): all returned HTTP `422`.
- `PUT` / `DELETE /api/v1/admin/list-entry`: missing/wrong `X-Admin-Key` returned `403`; valid key updated rules and immediately invalidated `CACHE`; subdomain blocking (`example.com` with `include_subdomains=True`), boundary isolation (`notexample.com` unaffected), and allow precedence (`sub.example.com` allowed) all passed; SQLite `urls` (`24`), `verdicts` (`29`), and `model_versions` (`task2-002`) persisted cleanly.
