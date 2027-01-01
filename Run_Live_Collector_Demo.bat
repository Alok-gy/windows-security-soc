@echo off
title Windows Security SOC - Live Collector Demo
cd /d "%~dp0"
python demo_live_collector.py
if errorlevel 1 (
    echo.
    pause
)
