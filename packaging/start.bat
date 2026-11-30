@echo off
chcp 65001 >nul
cd /d "%~dp0"
title Action2MCP
a2m.exe start
if errorlevel 1 (
  echo.
  pause
  exit /b 1
)
exit /b 0
