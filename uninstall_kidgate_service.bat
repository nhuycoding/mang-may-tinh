@echo off
setlocal EnableExtensions EnableDelayedExpansion
chcp 65001 >nul
title KidGate - Go che do chay ngam (Windows Service)
cd /d "%~dp0"

echo ============================================================================
echo   KidGate - Go bo che do chay ngam Windows Service (OGKAgent)
echo ============================================================================
echo.
echo Script nay se:
echo   1. Xac thuc mat khau Phu huynh de chong tre em tu go bo.
echo   2. Khoi phuc DNS mang ve tu dong (DHCP).
echo   3. Dung va xoa Windows Service OGKAgent + tat Tray UI khoi dong cung Windows.
echo.

set "PY_EXE=%~dp0.venv\Scripts\python.exe"
if not exist "!PY_EXE!" set "PY_EXE=python"

set "PURGE_FLAG="
set /p "PURGE=Ban co muon xoa luon du lieu ghep doi cu (C:\ProgramData\OGK-Agent)? (y/N): "
if /i "!PURGE!"=="y" set "PURGE_FLAG=-PurgeData"

echo.
echo [KidGate] Dang kiem tra quyen Administrator...
net session >nul 2>&1
if errorlevel 1 (
    echo [KidGate] Dang yeu cau quyen Administrator...
    powershell -NoProfile -Command "Start-Process cmd -Verb RunAs -ArgumentList '/c \"\"%~f0\"\"'"
    exit /b 0
)

echo [KidGate] Dang chay trinh go bo...
echo           (Hay nhap mat khau Phu huynh neu duoc hoi)
echo.

set "ROOT_DIR=%~dp0"
if "!ROOT_DIR:~-1!"=="\" set "ROOT_DIR=!ROOT_DIR:~0,-1!"
powershell -NoProfile -ExecutionPolicy Bypass -File "!ROOT_DIR!\agent\scripts\uninstall_agent.ps1" -PythonExe "!PY_EXE!" -ProjectRoot "!ROOT_DIR!" !PURGE_FLAG!
if errorlevel 1 (
    echo.
    echo [LOI] Go bo that bai hoac da bi huy.
    pause
    exit /b 1
)

echo.
echo [OK] Hoan tat! May da duoc go che do chay ngam.
pause
exit /b 0
