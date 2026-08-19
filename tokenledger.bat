@echo off
rem Double-click this to open the ledger.
rem It works from anywhere: %~dp0 is the folder this file lives in, so the
rem package is importable no matter what directory the shell started in.

setlocal
title tokenledger
cd /d "%~dp0"

set "PY="
where python >nul 2>nul && set "PY=python"
if defined PY goto run

where py >nul 2>nul && set "PY=py"
if defined PY goto run

echo.
echo   Python was not found on this machine.
echo.
echo   Install it from https://www.python.org/exports/ and make sure
echo   "Add python.exe to PATH" is ticked during setup, then run this again.
echo.
pause
exit /b 1

:run
%PY% -m tokenledger %*
if errorlevel 1 (
    echo.
    echo   tokenledger exited with an error ^(code %errorlevel%^).
    pause
)
exit /b %errorlevel%
