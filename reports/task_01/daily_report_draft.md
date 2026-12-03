# Draft for 9 December 2026 — update after that day's verification

**Task:** Task 1 — Data and baseline  
**Progress completed:** During pre-assessment preparation on 3 December, I implemented the dataset pipeline, database schema, baseline model and initial URL-check API. The pipeline processed 235,795 UCI records and retained 234,669 valid unique URLs.  
**Technical implementation:** I added deterministic URL normalization and lexical feature extraction, seven relational database tables, hostname-separated baseline training, model serialization and `POST /api/v1/check` with prediction logging.  
**Testing and verification:** The baseline measured precision 0.9839, recall 0.9365 and F1 0.9596 on a hostname-separated diagnostic split. Twelve automated tests passed. Manual probes also exposed false positives on well-known homepage URLs, which I recorded for Task 2 rather than hiding behind the aggregate score. [Add the actual 9 December HTTP recheck here.]  
**Challenges and resolutions:** The managed development environment blocked automatic dataset download and localhost sockets. I used the official manually downloaded UCI ZIP, recorded its SHA-256, and verified application logic and persistence directly. I also corrected contradictory explanation wording found during integration testing.  
**Current status:** Task 1 code, data processing and baseline artifact are prepared. Live HTTP transport must be rechecked on 9 December before this report is submitted.  
**Next milestone:** Improve benign coverage and evaluation design, compare models, implement explanations, administrative overrides and caching for Task 2.
