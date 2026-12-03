@echo off
setlocal
set "PROJECT_DIR=%~dp0"
set "VENV_PY=%PROJECT_DIR%.venv\Scripts\python.exe"

if exist "%VENV_PY%" (
    "%VENV_PY%" "%PROJECT_DIR%secrecon.py" %*
    exit /b %ERRORLEVEL%
)

where py >nul 2>nul
if not errorlevel 1 (
    py -3 "%PROJECT_DIR%secrecon.py" %*
    exit /b %ERRORLEVEL%
)

where python >nul 2>nul
if not errorlevel 1 (
    python "%PROJECT_DIR%secrecon.py" %*
    exit /b %ERRORLEVEL%
)

echo [ERROR] Python 3 was not found.
echo Install Python 3.10 or newer from https://www.python.org/downloads/windows/
echo During installation, enable "Add python.exe to PATH".
exit /b 9009
