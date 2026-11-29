@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist "%USERPROFILE%\anaconda3\python.exe" (set "PY=%USERPROFILE%\anaconda3\python.exe") else (set "PY=python")

echo ============================
echo    Red Teaming ^& Evaluation
echo ============================
echo  (add --live to also attack Ollama directly)
echo.
"%PY%" red_team_eval.py %*
echo.
pause
