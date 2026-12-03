# Draft for 10 December 2026 — update before submission

**Task:** Task 2 — Final model, explanations, policy and caching

**Progress completed:** Investigated the `task2-001` benign-domain false-positive failure on 4 December, implemented `www.` lexical canonicalization and directional explanations, built a provenance-tracked multi-source dataset (UCI PhiUSIIL + Mendeley `10.17632/vfszbj9b36.1` + Tranco `94LZ2`), and trained replacement candidate `task2-002.joblib` while preserving `baseline.joblib` and `task2-001.joblib`.

**Technical implementation:** Evaluated `HistGradientBoosting` and `ExtraTrees` across `718,372` registrable-domain-disjoint URLs (`0` overlap), selected `HistGradientBoosting` at threshold `0.65` on validation only, and verified `POST /api/v1/check`, `PUT`/`DELETE /api/v1/admin/list-entry`, cache invalidation, and SQLite persistence over live HTTP against `uvicorn`.

**Testing and verification:** Held-out test F1 was `0.9309` (precision `0.9584`, recall `0.9049`, FPR `0.0133`); independent Tranco 5,000-domain false positives dropped from `92.48%` (`task2-001`) to `0.10%` (`5 / 5,000`), and all 6 previously misclassified bare domains (`google.com`, `microsoft.com`, `wikipedia.org`, `openai.com`, `github.com`, `example.com`) plus full-path benign probes scored `safe` (`0.0089–0.1470`). `18` automated tests passed (`4.69 s`) and live HTTP integration passed.

**Challenges and resolutions:** PhiUSIIL's benign split contained 100% `https://www.<domain>/` URLs with zero bare domains or paths. Combining Mendeley full-path benign URLs, Tranco apex domains, and `www.` feature canonicalization resolved bare-domain and HTTPS-path false positives. Plain `http://` URLs remain flagged due to zero benign HTTP coverage across both open datasets, and short HTTPS abuse URLs remain a URL-only lexical limitation.

**Current status:** `task2-002.joblib` meets all Task 2 numeric (`F1 >= 0.92`) and practical benign-coverage criteria and is ready for activation upon approval (`baseline.joblib` remains the active default until approved). Reverify on 10 December before submitting.

**Next milestone:** Obtain sign-off to activate `task2-002.joblib`, then proceed to Task 3 (browser extension and admin console).
