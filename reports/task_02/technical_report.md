# Task 2 — Final Model, Validation, and Explanations

Official report date: 10 December 2026. Work performed: 4 December 2026.

## Implemented

- Added brand edit-distance lookalike, TLD length, encoded-sequence, and hostname digit-ratio URL features (`21` total URL-only features; zero network requests).
- Diagnosed the `task2-001` benign-domain failure (`>0.9999` on 6 familiar domains) and confirmed it was caused by PhiUSIIL benign-class uniformity (`100%` `www.`, `https://`, and `/` root path) paired with directional `explain()` wording defects (detailed in `reports/task_02/root_cause_analysis.md`).
- Updated `extract_features()` in `backend/app/features.py` with `canonicalize_www: bool = True` so leading `www.` does not split bare domains from `www.` hosts, while keeping `canonicalize_www=False` available for legacy bundle comparison and preserving `normalize_url()` for exact-host overrides.
- Fixed directional perturbation explanations in `backend/app/task2.py` so high-value descriptions only fire when a feature exceeds its training median and unencrypted `http://` (`https == 0`) is surfaced accurately.
- Prepared a provenance-tracked `718,372`-URL multi-source dataset (`scripts/prepare_task2_data.py`) combining UCI PhiUSIIL (`CC BY 4.0`), Mendeley `10.17632/vfszbj9b36.1` (`CC BY 4.0`, adding full-path benign URLs), and Tranco `94LZ2` (`50,000` apex root URLs, keeping `5,000` disjoint Tranco domains and all 6 probe domains strictly out of benign training).
- Trained and saved `ml/artifacts/task2-002.joblib` (`scripts/train_task2_v2.py`) while preserving `baseline.joblib` and `task2-001.joblib`.

## Actual Evaluation (`task2-002`)

| Measure | Result |
| --- | ---: |
| Combined dataset | `718,372` URLs (`515,139` benign / `203,233` phishing) |
| Training / Validation / Held-out test | `461,482` / `117,619` / `139,271` |
| Selected candidate | `HistGradientBoosting` (validation F1 `0.9301` vs `ExtraTrees` `0.9250`) |
| Validation-selected threshold | `0.65` |
| Held-out precision / recall / F1 | `0.9584` / `0.9049` / `0.9309` |
| Confusion matrix TN / FP / FN / TP | `102,617 / 1,384 / 3,355 / 31,915` |
| False-positive rate / False-negative rate | `0.0133` / `0.0951` |
| Independent Tranco 5,000-domain suite | `5 / 5,000` false positives (`0.10%` FPR) |
| Six unseen benign bare domains | `6 / 6` safe (`0.0104–0.0155`) |

## Remaining Weaknesses & Activation Recommendation

- **Unencrypted HTTP bias:** Both PhiUSIIL and Mendeley lack benign `http://` samples, so `http://example.com` still scores `0.999984` (`phishing`, explained as unencrypted HTTP).
- **URL-only ceiling on hosting abuse & short HTTPS paths:** Benign-looking URLs on abused hosting services (e.g., `https://sites.google.com/view/ctz03`) or short HTTPS random-path URLs (e.g., `https://04215455.xyz/vmjddusx/third/7`) cannot be reliably separated by lexical features alone (`0.0951` FNR).
- **IDN punycode tradeoff:** Including real IDN domains from Tranco/Mendeley reduces false positives on legitimate IDNs but lowers the score on bare punycode lookalikes such as `https://xn--pypal-4ve.com` (`0.12–0.15` without suspicious path/keywords).
- **Activation status:** `task2-002.joblib` remains **inactive** (`backend/app/main.py` still defaults to `baseline.joblib`) pending explicit team sign-off. **Recommendation:** Safe to activate `task2-002.joblib` for Task 2 local/internal testing (drastically outperforms both `baseline-001` and `task2-001` on real-world benign URLs with `0.9309` F1 and `0.10%` independent benign FPR), while preserving allow/block admin overrides and documenting the `http://` caveat for Task 3/4.

Reverify on 10 December 2026 before formal CEHPOINT submission.
