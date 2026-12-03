@echo off
setlocal EnableExtensions
cd /d "%~dp0"

echo.
echo  CZX Web Kit - Windows CMD Setup
echo  =================================

where py >nul 2>nul
if not errorlevel 1 (
    set "PYTHON=py -3"
    goto python_found
)

where python >nul 2>nul
if not errorlevel 1 (
    set "PYTHON=python"
    goto python_found
)

echo [ERROR] Python 3.10 or newer was not found.
echo Download it from https://www.python.org/downloads/windows/
echo IMPORTANT: Enable "Add python.exe to PATH" during installation.
exit /b 1

:python_found
echo [1/3] Creating virtual environment...
if not exist ".venv\Scripts\python.exe" (
    %PYTHON% -m venv .venv
    if errorlevel 1 goto failed
)

echo [2/3] Installing dependencies...
".venv\Scripts\python.exe" -m pip install --upgrade pip
if errorlevel 1 goto failed
".venv\Scripts\python.exe" -m pip install -r requirements.txt
if errorlevel 1 goto failed

echo [3/3] Checking installation...
".venv\Scripts\python.exe" secrecon.py --version
if errorlevel 1 goto failed

echo.
echo [SUCCESS] CZX Web Kit is ready.
echo.
echo Run from this folder:
echo   czx.bat --help
echo   czx.bat example.com --yes --format both
echo.
echo Reports are saved in the czx_reports folder.
echo You can also double-click czx.bat only to see its help by running it without arguments.
exit /b 0

:failed
echo.
echo [ERROR] Setup failed. Review the error messages above.
exit /b 1
