@echo off
rem BlueOps-Toolkit Windows one-click build (ASCII + CRLF on purpose, do not save as UTF-8)
rem Usage: double-click, or  build\build_windows.bat [owner] [--nopause]
setlocal EnableExtensions
title BlueOps-Toolkit Windows Build
cd /d "%~dp0.."

set "OWNER=%~1"
if "%OWNER%"=="" set "OWNER=internal"
set "PY="
set "CHECK=import sys;sys.exit(0 if sys.version_info>=(3,8) else 1)"

py -3 -c "%CHECK%" >nul 2>nul && set "PY=py -3"
if not defined PY python -c "%CHECK%" >nul 2>nul && set "PY=python"
if not defined PY python3 -c "%CHECK%" >nul 2>nul && set "PY=python3"
if not defined PY goto nopy

echo [*] Using: %PY%
%PY% -X utf8 "build\build_exe.py" --owner "%OWNER%"
set "RC=%ERRORLEVEL%"
echo.
if "%RC%"=="0" echo [+] Done: %CD%\dist\BlueOps-Toolkit.exe
if not "%RC%"=="0" echo [x] Build failed, exit code %RC%. Log: %CD%\build\build_windows.log
goto end

:nopy
echo [x] Python 3.8+ not found on this BUILD machine.
echo     Install from https://www.python.org/downloads/ and tick "Add python.exe to PATH".
echo     The Microsoft Store "python" alias does not work: Settings - Apps - App execution aliases - turn off python.exe
echo     Target servers do NOT need Python, only the build machine does.
set "RC=9009"

:end
if /i not "%~2"=="--nopause" pause
endlocal & exit /b %RC%
