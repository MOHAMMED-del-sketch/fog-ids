@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Mohammed\anaconda3\python.exe
"%PY%" -m pip install pandas >nul 2>&1
"%PY%" show_dataset.py
