@echo off
chcp 65001 >nul
title ESP DNS AdBlock - 本地烧录页
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows\tool.ps1" serve
pause
