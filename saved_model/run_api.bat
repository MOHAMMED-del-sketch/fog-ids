@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist "%USERPROFILE%\anaconda3\python.exe" (set "PY=%USERPROFILE%\anaconda3\python.exe") else (set "PY=python")

echo ============================
echo    Network Attack Detector
echo ============================
echo Installing libraries (first time only)...
"%PY%" -m pip install -r requirements.txt >nul 2>&1

echo.
echo Starting the API...
echo.
echo  When you see "Application startup complete", open your browser at:
echo.
echo      http://localhost:8000/docs
echo.
echo  (press CTRL+C here to stop the server)
echo ============================
echo.
"%PY%" -m uvicorn api:app --host 127.0.0.1 --port 8000
pause
