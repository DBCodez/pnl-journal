@echo off
setlocal EnableExtensions DisableDelayedExpansion
title PnL Journal (Localhost 127.0.0.1)
set "APP_DIR=%~dp0"
cd /d "%APP_DIR%"
if not exist "%APP_DIR%journal_server.py" goto :not_extracted

:: Prevent Windows Python Install Manager from auto-downloading before user consent
set "PYTHON_MANAGER_AUTOMATIC_INSTALL=0"
set "PYMANAGER_NO_AUTO_INSTALL=1"

call :find_python
if defined PY_EXE goto :found_py

:scan_args_no_py
if "%~1"=="" goto :check_winget
if /I "%~1"=="--stop" goto :stop_no_py
if /I "%~1"=="--self-check" exit /b 1
if /I "%~1"=="--build-release-bundle" exit /b 1
if /I "%~1"=="--background-worker" exit /b 1
if /I "%~1"=="--complete-update-takeover" exit /b 1
shift /1
goto :scan_args_no_py

:stop_no_py
echo [PnL Journal] Python 3.9+ was not found ^(no running server to stop^).
exit /b 0

:not_extracted
echo.
echo [PnL Journal] Please extract the downloaded .zip archive first.
echo Right-click the .zip file, choose "Extract All...", and run Launch_Journal.bat from the extracted folder.
echo.
pause
exit /b 1

:check_winget
where winget <nul >nul 2>nul || goto :manual_py
where choice <nul >nul 2>nul || goto :manual_py

set "WG_CMD=winget install --id Python.Python.3.14 -e --source winget --scope user --accept-package-agreements --accept-source-agreements"

echo.
echo [PnL Journal] Python 3.9+ was not found on this PC.
echo.
echo Would you like to install official Python 3.14 ^(Python Software Foundation^) now via Windows Winget?
echo   - Per-user install under %%LocalAppData%%\Programs\Python ^(typically no Admin prompt^)
echo   - Pressing Y contacts Microsoft winget and python.org and accepts PSF package terms:
echo     %WG_CMD%
echo   - Pressing N makes zero network connections.
echo.
choice /C YN /N /M "Install Python 3.14 now? [Y/N]: "
if errorlevel 255 goto :manual_py
if errorlevel 2 goto :declined_py
if errorlevel 1 goto :install_py
goto :declined_py

:install_py
echo.
echo Running: %WG_CMD%
echo.
%WG_CMD%
set "WG_RC=%ERRORLEVEL%"
call :find_python
if defined PY_EXE goto :found_py
echo.
echo [WARN] Automatic Python installation did not complete ^(winget code: %WG_RC%^).
goto :manual_py

:declined_py
echo.
echo Skipped automatic install ^(zero network requests made^).
goto :manual_py

:manual_py
echo.
echo Please install Python 3.9+ from https://www.python.org/downloads/
echo ^(check "Add python.exe to PATH" on the first installer screen^), then run Launch_Journal.bat again.
echo.
pause
exit /b 1

:find_python
set "PY_EXE="
set "PY_ARGS="
set "CAND=python"
call :try_cand && exit /b 0
py -3 -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" <nul >nul 2>nul && (
    set "PY_EXE=py"
    set "PY_ARGS=-3"
    exit /b 0
)
for %%M in (16 15 14 13 12 11 10 9) do (
    if defined LocalAppData (
        set "CAND=%LocalAppData%\Programs\Python\Python3%%M\python.exe"
        call :try_cand && exit /b 0
        set "CAND=%LocalAppData%\Programs\Python\Python3%%M-arm64\python.exe"
        call :try_cand && exit /b 0
        set "CAND=%LocalAppData%\Programs\Python\Python3%%M-32\python.exe"
        call :try_cand && exit /b 0
        set "CAND=%LocalAppData%\Python\pythoncore-3.%%M-64\python.exe"
        call :try_cand && exit /b 0
        set "CAND=%LocalAppData%\Python\pythoncore-3.%%M-arm64\python.exe"
        call :try_cand && exit /b 0
    )
    if defined ProgramFiles (
        set "CAND=%ProgramFiles%\Python3%%M\python.exe"
        call :try_cand && exit /b 0
        set "CAND=%ProgramFiles%\Python3%%M-arm64\python.exe"
        call :try_cand && exit /b 0
    )
)
exit /b 1

:try_cand
if not "%CAND%"=="python" (
    if not exist "%CAND%" exit /b 1
)
"%CAND%" -c "import sys; sys.exit(0 if sys.version_info >= (3, 9) else 1)" <nul >nul 2>nul || exit /b 1
set "PY_EXE=%CAND%"
set "PY_ARGS="
exit /b 0

:found_py
(
    echo Launching PnL Journal ^(http://127.0.0.1:8765/^) ...
    "%PY_EXE%" %PY_ARGS% "%APP_DIR%journal_server.py" --detach %* || (
        call set "RC=%%ERRORLEVEL%%"
        echo.
        call echo [ERROR] PnL Journal exited with code %%RC%%.
        pause
        call exit /b %%RC%%
    )
    exit /b 0
)
