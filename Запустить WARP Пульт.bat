@echo off
cd /d "%~dp0"
where pyw >nul 2>&1
if %errorlevel%==0 (
    start "" pyw "warp_remote\warp_remote.py" %*
) else (
    start "" pythonw "warp_remote\warp_remote.py" %*
)
