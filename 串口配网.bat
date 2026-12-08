@echo off
chcp 65001 >nul
title ESP DNS AdBlock - 串口配置 WiFi
powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0windows\tool.ps1" provision
pause
