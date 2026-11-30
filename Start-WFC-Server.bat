@echo off
title HgReloaded Custom WFC Server
cd /d "%~dp0"
set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "%PY_EXE%" set "PY_EXE=python"
"%PY_EXE%" -u "%~dp0start_wfc_server.py" %*
if %errorlevel% neq 0 (
    echo.
    echo WFC Server exited with errorlevel %errorlevel%.
    pause
)
