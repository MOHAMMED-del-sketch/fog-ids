@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist "%USERPROFILE%\anaconda3\python.exe" (set "PY=%USERPROFILE%\anaconda3\python.exe") else (set "PY=python")

echo.
echo ============================
echo     FOG IDS + OLLAMA
echo ============================
echo Installing libraries (first time only)...
"%PY%" -m pip install -r requirements.txt >nul 2>&1

where ollama >nul 2>&1
if errorlevel 1 (
    echo.
    echo  Ollama is not installed. Install it with:
    echo      winget install Ollama.Ollama
    echo  then open a new window and run this file again.
    echo.
    pause
    exit /b 1
)

rem Start Ollama only if it is not already running (the Ollama app usually starts it)
curl -s http://localhost:11434 >nul 2>&1
if errorlevel 1 (
    echo Starting Ollama...
    start "OLLAMA" /min cmd /k ollama serve
    timeout /t 5 >nul
) else (
    echo Ollama is already running.
)

echo Checking the llama3.2 model (downloads it the first time, ~2 GB)...
ollama pull llama3.2

echo Checking the bge-m3 model for the semantic Guard (downloads it the first time, ~1.2 GB)...
ollama pull bge-m3

echo Starting the API...
start "FOG API + AI (8000)" cmd /k ""%PY%" -m uvicorn api:app --host 127.0.0.1 --port 8000"
timeout /t 5 >nul

echo Opening the UI...
start "" http://127.0.0.1:8000/ui

echo.
echo  Done! The protected chat tab now works.
echo.
echo  UI:        http://127.0.0.1:8000/ui
echo  API docs:  http://127.0.0.1:8000/docs
echo  Red Team:  double-click  test.bat
echo.
pause
