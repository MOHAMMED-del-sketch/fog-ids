@echo off
chcp 65001 >nul
cd /d "%~dp0"

set PY=C:\Users\Mohammed\anaconda3\python.exe

echo ============================
echo    Red Teaming ^& Evaluation
echo ============================
echo  (add --live to also attack Ollama directly)
echo.
"%PY%" red_team_eval.py %*
echo.
pause
