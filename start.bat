@echo off
rem Starts the Agentic SOC and the company infrastructure it protects. Double-click it, or run it from a command prompt.
rem Any option is passed on to run.py, for example:  start.bat --no-attacks   or   start.bat --listen 0.0.0.0
rem Ctrl+C stops everything.

setlocal
cd /d "%~dp0"

rem Set up once if the virtual environment is missing.
if not exist ".venv\Scripts\python.exe" (
    echo The virtual environment is missing. Running setup.ps1 first...
    powershell -NoProfile -ExecutionPolicy Bypass -File "%~dp0setup.ps1"
    if errorlevel 1 (
        echo Setup failed. The reason is above.
        pause
        exit /b 1
    )
)

rem Node.js, if it is unzipped in the user's profile, for rebuilding the pages with --build.
if exist "%LOCALAPPDATA%\Programs\node-v24.24.0-win-x64\node.exe" (
    set "PATH=%LOCALAPPDATA%\Programs\node-v24.24.0-win-x64;%PATH%"
)

".venv\Scripts\python.exe" run.py %*
set "CODE=%ERRORLEVEL%"

rem Keep the window open after an error, so the reason can be read.
if not "%CODE%"=="0" pause
exit /b %CODE%
