@echo off
chcp 65001 >nul
cd /d "%~dp0"
set PY=C:\Users\Mohammed\anaconda3\python.exe
echo Testing the model on held-out data...
echo.
"%PY%" -m pip install pandas scikit-learn joblib >nul 2>&1
"%PY%" test_model.py
