"""Windowless Windows launcher used for local browser verification."""
import os
import sys
from pathlib import Path

PROJECT_ROOT = Path(
    r"C:\Users\91790\Documents\Codex\2026-12-03\new-chat-3\cehpoint-phishing-link-checker"
)
ROOT = PROJECT_ROOT if (PROJECT_ROOT / "backend").is_dir() else Path(__file__).resolve().parent
(ROOT / "outputs").mkdir(exist_ok=True)
(ROOT / "outputs" / "pyw-started.log").write_text("Python launcher entered.\n", encoding="utf-8")

try:
    import uvicorn

    os.chdir(ROOT)
    sys.path.insert(0, str(ROOT / "backend"))
    os.environ.setdefault("DATABASE_URL", "sqlite:///backend/phishing.db")
    with (ROOT / "outputs" / "pyw-started.log").open("a", encoding="utf-8") as log:
        log.write("Uvicorn imported; starting server.\n")
    uvicorn.run(
        "app.main:app",
        host="127.0.0.1",
        port=8010,
        log_config=None,
        access_log=False,
    )
except BaseException:
    import traceback

    (ROOT / "outputs" / "pyw-error.log").write_text(traceback.format_exc(), encoding="utf-8")
