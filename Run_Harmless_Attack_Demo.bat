@echo off
title Windows Security SOC - Harmless Attack Demo
cd /d "%~dp0"
python demo_teacher.py
if errorlevel 1 (
    echo.
    echo Demo exited with an error. Make sure the SOC server is running:
    echo   python -m backend.main
    pause
)
