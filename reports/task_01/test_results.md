# Task 1 test evidence — 3 December 2026

| Check | Result |
| --- | --- |
| URL normalization and invalid input unit tests | Passed |
| Seven-table SQLite schema test | Passed |
| Endpoint validation and missing-model response logic | Passed |
| Missing dataset error | Passed |
| Reproducible preparation with a small synthetic test fixture | Passed; fixture used only to test preprocessing logic |
| `python -m pytest backend/tests -q` | **11 passed in 2.67 s** |
| Official data ingestion | Pending actual ZIP |
| Training and model loading | Pending actual ZIP |
| HTTP startup and live check | Unverified; sandbox blocks local sockets (WinError 10013) |

These tests do not establish classification accuracy or a working live HTTP response.
