# Draft for 10 December 2026 — update before submission

**Task:** Task 2 — Final model, explanations, policy and caching

**Progress completed:** Prepared a versioned candidate model on 4 December with additional lexical features, model-based explanations, administrator allow/block rules and caching.

**Technical implementation:** Compared two classifiers on a domain-separated validation set and selected a threshold before final testing. Added SQLite-backed policy overrides with exact/subdomain matching and cache invalidation.

**Testing and verification:** The held-out test F1 was 0.9657; precision 0.9641 and recall 0.9674. Sixteen tests passed. Manual benign-homepage checks exposed severe false positives.

**Challenges and resolutions:** The supplied research data does not cover familiar bare safe domains. I retained the model as an inactive candidate and documented the need for a licensed benign top-sites source and renewed evaluation.

**Current status:** Numeric model target met; practical false-positive acceptance and live HTTP integration remain incomplete. Update this after actual work on 10 December.

**Next milestone:** Address benign coverage and verify the final model before proceeding to the employee extension and admin console.
