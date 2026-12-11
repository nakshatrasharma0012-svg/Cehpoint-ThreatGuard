@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo [ERROR] Virtual environment not found at .venv\Scripts\python.exe
    echo Create it with: py -3.12 -m venv .venv ^&^& .venv\Scripts\python.exe -m pip install -r requirements.txt
    exit /b 1
)

if "%PHISHING_ADMIN_KEY%"=="" (
    if exist ".env" (
        echo [INFO] Loading PHISHING_ADMIN_KEY from .env file.
    ) else (
        echo ==============================================================
        echo  Phishing Link Checker - Admin Key Configuration
        echo ==============================================================
        echo PHISHING_ADMIN_KEY is not currently set and .env was not found.
        set /p PHISHING_ADMIN_KEY=Enter an admin key for this session: 
    )
)

echo.
echo ==============================================================
echo  Starting Cehpoint Phishing Link Checker Server
echo ==============================================================
echo  Public Checker : http://127.0.0.1:8000/
echo  Admin Login    : http://127.0.0.1:8000/admin/login.html
echo  Admin Console  : http://127.0.0.1:8000/admin/index.html
echo  Model Metrics  : http://127.0.0.1:8000/model
echo  Swagger Docs   : http://127.0.0.1:8000/docs
echo  Health Check   : http://127.0.0.1:8000/health
echo ==============================================================
echo.

".venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000
