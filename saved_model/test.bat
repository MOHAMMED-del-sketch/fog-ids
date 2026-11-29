@echo off
chcp 65001 >nul
cd /d "%~dp0"

if exist "%USERPROFILE%\anaconda3\python.exe" (set "PY=%USERPROFILE%\anaconda3\python.exe") else (set "PY=python")

echo Running the Red Team test...
echo  (add --live to also attack Ollama directly, or --rescore to re-check saved replies)
echo.
"%PY%" red_team_eval.py %*
echo.
echo  Report: RED_TEAM_REPORT.md
pause
