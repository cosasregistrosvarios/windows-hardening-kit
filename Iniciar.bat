@echo off
:: Windows Hardening Kit - Portable Launcher
:: Requests Administrator privileges and launches the main menu

title Windows Hardening Kit Launcher
color 0A

echo.
echo ========================================
echo   WINDOWS HARDENING KIT - PORTABLE
echo ========================================
echo.

:: Check if running as Administrator
net session >nul 2>&1
if %errorLevel% neq 0 (
    echo [INFO] Administrator privileges required.
    echo [INFO] Re-launching with elevation...
    echo.
    powershell.exe -NoProfile -ExecutionPolicy Bypass -Command ^
        "Start-Process powershell.exe -Verb RunAs -ArgumentList '-NoProfile -ExecutionPolicy Bypass -File \"%~dp0SCRIPTS\00-Inicio.ps1\"' -WorkingDirectory '%~dp0'"
    exit /b
)

echo [OK] Running as Administrator
echo [INFO] Launching Windows Hardening Manager...
echo.

:: Launch main menu script
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0SCRIPTS\00-Inicio.ps1"

echo.
echo [INFO] Session ended.
pause