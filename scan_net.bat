@echo off
setlocal
cd /d "%~dp0"

python scan_net.py %*
set "EXIT_CODE=%ERRORLEVEL%"

if "%~1"=="" (
    echo.
    pause
) else if not "%EXIT_CODE%"=="0" (
    echo.
    pause
)

exit /b %EXIT_CODE%
