# Task 2 verification — 4 December 2026

- `python scripts/train_task2.py`: succeeded on the real UCI-derived prepared dataset; metrics are in `ml/artifacts/task2_metrics.json`.
- `python -m pytest backend/tests -q`: **16 passed in 4.65 s** after the admin mutation test was added.
- Feature determinism and brand lookalike test: passed.
- Cached model call reuse, exact hostname boundary, block override and allow precedence: passed.
- Admin key absent/wrong/correct cases and policy endpoint cache invalidation: passed.
- Candidate loaded for six manually selected familiar benign homepages: all falsely classified as phishing with probabilities above 0.9999. This blocks activation.
- Browser/API HTTP integration of admin endpoints: unverified in the managed localhost namespace.
