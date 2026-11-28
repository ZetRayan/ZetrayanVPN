@echo off
cd /d "%~dp0"
if exist "%~dp0ZetrayanVPN.exe" (
    start "" "%~dp0ZetrayanVPN.exe" %*
) else (
    where pyw >nul 2>&1
    if %errorlevel%==0 (
        start "" pyw "app\main.py" %*
    ) else (
        start "" pythonw "app\main.py" %*
    )
)
