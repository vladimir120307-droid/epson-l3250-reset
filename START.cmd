@echo off
start "" powershell -NoProfile -ExecutionPolicy Bypass -WindowStyle Minimized -File "%~dp0epson-reset.ps1" -Action gui %*
