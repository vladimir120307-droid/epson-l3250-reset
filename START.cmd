@echo off
start "" /min powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0epson-reset.ps1" -Action gui %*
