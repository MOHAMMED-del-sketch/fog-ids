@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist "%USERPROFILE%\anaconda3\python.exe" (set "PY=%USERPROFILE%\anaconda3\python.exe") else (set "PY=python")

echo.
echo ============================
echo        FOG IDS
echo ============================
echo Installing libraries (first time only)...
"%PY%" -m pip install -r requirements.txt >nul 2>&1

echo Starting the API...
start "FOG API (8000)" cmd /k ""%PY%" -m uvicorn api:app --host 127.0.0.1 --port 8000"
timeout /t 5 >nul

echo Opening the UI...
start "" http://127.0.0.1:8000/ui

echo.
echo  Done! The API runs in the "FOG API (8000)" window.
echo.
echo  UI:        http://127.0.0.1:8000/ui
echo  API docs:  http://127.0.0.1:8000/docs
echo  Red Team:  double-click  test.bat
echo.
echo  Chat needs Ollama - use start_all_ollama.bat instead.
echo.
pause
