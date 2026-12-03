"""PyCharm entry point for the CEHPOINT Task 1 backend.

Open this file in PyCharm and press Ctrl+Shift+F10.
"""
import os
import sys
from pathlib import Path

import uvicorn

ROOT = Path(__file__).resolve().parent
BACKEND = ROOT / "backend"

os.chdir(ROOT)
sys.path.insert(0, str(BACKEND))
os.environ.setdefault("DATABASE_URL", "sqlite:///backend/phishing.db")


if __name__ == "__main__":
    print("Starting CEHPOINT Phishing Link Checker...")
    print("API documentation: http://127.0.0.1:8010/docs")
    print("Press Ctrl+C to stop the server.\n")
    uvicorn.run("app.main:app", host="127.0.0.1", port=8010)
