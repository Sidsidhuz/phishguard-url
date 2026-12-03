# Task 2 — Root-Cause Analysis: Benign Domain False Positives

Investigation date: 4 December 2026. Official Task 2 report date: 10 December 2026.

## Summary (Plain English)

The original Task 2 model (`task2-001`, `HistGradientBoostingClassifier`) scored **0.965747 F1** on the UCI PhiUSIIL held-out test set, yet predicted **> 0.9999 phishing probability** for `google.com`, `microsoft.com`, `wikipedia.org`, `openai.com`, `github.com`, and `example.com`.

The problem was **not** inverted labels, wrong class probability indexing, or train/inference feature mismatch. Instead, the UCI PhiUSIIL training dataset has a severe collection bias: **every single benign URL in the dataset (134,849 out of 134,849) starts with `www.`, uses `https://`, and points only to the bare root path `/` with no query string**. Any URL without `www.` (such as `https://google.com/`), any `http://` URL, or any URL with a path (such as `https://github.com/torvalds/linux`) occurred **exclusively** in phishing rows in PhiUSIIL. Both `baseline-001` and `task2-001` learned those collection artifacts as 100% phishing shortcuts.

## Confirmed Findings vs. Ruled-Out Hypotheses

| Check | Hypothesis | Outcome | Evidence |
| --- | --- | --- | --- |
| 1. Dataset label mapping | Labels inverted in `prepare_data.py` or training | **Ruled out** | Raw PhiUSIIL has `134,850` rows with `label=1` (`https://www.southbankmosaics.com`, legitimate) and `100,945` rows with `label=0` (`http://www.teramill.com`, phishing). `prepare_data.py` maps `row["label"] == "0"` to `phishing=1`. Processed `urls.csv` has `134,849` benign (`phishing=0`) and `99,820` phishing (`phishing=1`). |
| 2. Model class ordering | `predict_proba(...)[0][1]` returns benign probability | **Ruled out** | `model.classes_` is `[0, 1]` for both `baseline-001` and `task2-001`. `https://www.google.com/` scores `0.013992` (safe), confirming index `1` is the phishing class. |
| 3. Feature consistency | Training and inference use mismatched features | **Ruled out** | Both `scripts/train_task2.py` and `backend/app/task2.py` call `app.features.extract_features` with all 21 `FEATURE_NAMES` in identical order. |
| 4. URL normalization | Normalization corrupts bare domains | **Partial UX note, not the >0.9999 cause** | `normalize_url("google.com")` rejects scheme-less strings (`422 Only absolute HTTP(S) URLs are supported`). `normalize_url("https://google.com")` returns `"https://google.com/"` cleanly without inventing `www.`. |
| 5. Feature contributions & explanation direction | Single or joint lexical splits trigger false positives; `explain()` phrasing bug | **Confirmed** | For `https://google.com/` (`risk=0.999925` vs `0.013992` for `https://www.google.com/`), single-feature median perturbations show `subdomain_count` (`0` vs median `1`, delta `+0.293521`) and `dot_count` (`1` vs median `2`, delta `+0.048032`); joint tree splits require both `subdomain_count >= 1` and `dot_count >= 2` to reach benign leaves. Additionally, `task2.explain()` emitted `"The domain contains multiple subdomains."` when `subdomain_count == 0` because `FEATURE_REASONS` ignored perturbation direction. |
| 6. Dataset collection bias | PhiUSIIL benign URLs are structurally uniform | **Confirmed primary root cause** | In `ml/data/processed/urls.csv`, among `134,849` benign rows: `starts_www = 134,849` (100%), `https = 134,849` (100%), `path == "/"` and empty query `= 134,849` (100%). Among `99,820` phishing rows: `no_www = 58,222` (`13,743` bare 1-dot domains), `http = 51,488`, `path_length > 1 = 27,088`, `query > 0 = 6,041`. None of the 6 probe domains have benign rows in PhiUSIIL (`google.com` has `772` phishing abuse rows on `sites.google.com` / `accounts.google.com`). |

## Observed Impact of the Dataset Bias on `task2-001`

| Input URL | `task2-001` Phishing Score | Cause |
| --- | ---: | --- |
| `https://www.google.com/` | `0.0140` | Matches PhiUSIIL benign template (`https`, `www.`, `/`) |
| `https://google.com/` | `0.9999` | Missing `www.` (`subdomain_count=0`, `dot_count=1`) |
| `http://www.google.com/` | `1.0000` | Uses `http://` (`0` benign HTTP rows in PhiUSIIL) |
| `https://www.google.com/search?q=test` | `1.0000` | Non-root path & query (`0` benign path/query rows in PhiUSIIL) |
| `https://github.com/torvalds/linux` | `1.0000` | Missing `www.` and non-root path |
| `https://www.microsoft.com/en-us/` | `0.9999` | Non-root path |
