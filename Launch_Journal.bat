@echo off
setlocal EnableExtensions
title PnL Journal (Localhost 127.0.0.1)
cd /d "%~dp0"

set "PY_CMD="

:: Prefer a verified real Python 3.9+ interpreter (skipping the Windows Store stub)
python -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    set "PY_CMD=python"
    goto :found_py
)

py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" >nul 2>nul
if %ERRORLEVEL% EQU 0 (
    set "PY_CMD=py -3"
    goto :found_py
)

echo.
echo [ERROR] Python 3.9+ was not found on PATH.
echo Please install Python 3 from https://www.python.org/downloads/ and check "Add Python to PATH".
echo.
pause
exit /b 1

:found_py
(
    echo Launching PnL Journal ^(http://127.0.0.1:8765/^) ...
    %PY_CMD% "%~dp0journal_server.py" --detach %*
    if errorlevel 1 (
        call set "RC=%%ERRORLEVEL%%"
        echo.
        call echo [ERROR] PnL Journal exited with code %%RC%%.
        pause
        call exit /b %%RC%%
    )
    exit /b 0
)
