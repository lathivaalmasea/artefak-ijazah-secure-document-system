@echo off
setlocal
cd /d "%~dp0" || exit /b 1
if not exist ".venv\Scripts\python.exe" goto find_python
".venv\Scripts\python.exe" -c "import struct,sys;sys.exit(sys.version_info[:2]!=(3,13) or struct.calcsize('P')!=8)" >nul 2>&1
if errorlevel 1 goto wrong_venv
goto install
:find_python
py -3.13 -c "import struct,sys;sys.exit(struct.calcsize('P')!=8)" >nul 2>&1
if not errorlevel 1 goto use_launcher
python -c "import struct,sys;sys.exit(sys.version_info[:2]!=(3,13) or struct.calcsize('P')!=8)" >nul 2>&1
if errorlevel 1 goto missing_python
python -m venv .venv || goto failed
goto install
:use_launcher
py -3.13 -m venv .venv || goto failed
:install
".venv\Scripts\python.exe" -m pip install -r requirements.txt || goto failed
".venv\Scripts\python.exe" -m pip check || goto failed
".venv\Scripts\python.exe" scripts\download_fonts.py || goto font_failed
echo Setup selesai. Jalankan jalankan.cmd.
exit /b 0
:wrong_venv
echo Venv yang ada bukan Python 3.13 64-bit. Gunakan ekstraksi bersih.
pause
exit /b 1
:missing_python
echo Pasang Python 3.13 64-bit dan aktifkan Python Launcher atau PATH.
pause
exit /b 1
:font_failed
echo Font Poppins belum siap. Periksa koneksi internet atau salin empat font asli dari ZIP proyek ke assets\fonts.
pause
exit /b 1
:failed
echo Setup gagal. Periksa pesan di atas, koneksi internet, dan izin folder.
pause
exit /b 1
