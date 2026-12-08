@echo off
chcp 65001 >nul
title ESP DNS AdBlock 工具
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows\tool.ps1"
echo.
pause
