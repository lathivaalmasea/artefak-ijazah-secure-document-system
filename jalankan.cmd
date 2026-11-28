@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if exist ".venv\Scripts\python.exe" goto launch
echo Jalankan setup.cmd terlebih dahulu.
pause
exit /b 1
:launch
".venv\Scripts\python.exe" -B main.py
set "app_exit=%errorlevel%"
if not "%app_exit%"=="0" pause
exit /b %app_exit%
