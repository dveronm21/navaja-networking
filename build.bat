@echo off
chcp 65001 >nul
title Build - Network Tools
color 0A
setlocal

set APP_NAME=NetworkTools
set ENTRY=network_tools.py
set DIST=dist
set BUILD=build
set PYTHON_EXE=C:\Python314\python.exe

if exist "%PYTHON_EXE%" (
  set PY=%PYTHON_EXE%
) else (
  set PY=python
)

echo.
echo ================================================
echo  BUILD PYINSTALLER - Network Tools
echo ================================================
echo.

%PY% --version >nul 2>&1
if errorlevel 1 (
  echo ERROR: Python no esta instalado o no esta en PATH
  pause
  exit /b 1
)

%PY% -m PyInstaller --version >nul 2>&1
if errorlevel 1 (
  echo ERROR: PyInstaller no instalado. Ejecuta: pip install pyinstaller
  pause
  exit /b 1
)

set ONEFILE=
if /I "%1"=="onefile" set ONEFILE=--onefile

echo.
echo Iniciando build...
echo PY: %PY%
echo APP: %APP_NAME%
echo ENTRY: %ENTRY%
echo MODE: %ONEFILE%
echo.

%PY% -m PyInstaller ^
  --noconfirm ^
  --clean ^
  --windowed ^
  %ONEFILE% ^
  --name "%APP_NAME%" ^
  --distpath "%DIST%" ^
  --workpath "%BUILD%" ^
  --collect-all pysnmp ^
  --collect-all pyasn1 ^
  --collect-all pyasn1_modules ^
  --hidden-import pyasn1.compat.octets ^
  --hidden-import pysnmp.hlapi ^
  --hidden-import pysnmp.hlapi.asyncio ^
  --collect-all scapy ^
  --collect-all nmap ^
  --hidden-import scapy.all ^
  --collect-all tcp_latency ^
  --hidden-import ping3 ^
  --collect-all whois ^
  --hidden-import whois ^
  "%ENTRY%"

if errorlevel 1 (
  echo.
  echo ERROR en el build
  pause
  exit /b 1
)

echo.
echo OK: Build completado. Revisar carpeta: %DIST%\%APP_NAME%
echo.
pause
