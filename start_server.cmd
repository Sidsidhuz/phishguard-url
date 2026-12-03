@echo off
title CEHPOINT Phishing Link Checker - Task 1 API
cd /d "C:\Users\91790\Documents\Codex\2026-12-03\new-chat-3\cehpoint-phishing-link-checker"
echo Starting the Task 1 API at http://127.0.0.1:8000/docs
echo Keep this window open while using the API.
echo.
"C:\Python313\python.exe" -m uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
echo.
echo The server stopped. Review any error shown above.
pause
