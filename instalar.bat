@echo off
chcp 65001 >nul
title Navaja Suiza del Networking - Instalador
color 0A

echo.
echo ═══════════════════════════════════════════════════════════════
echo     NAVAJA SUIZA DEL NETWORKING - Instalador Automático
echo ═══════════════════════════════════════════════════════════════
echo.

:menu
echo [1] Instalación Completa (Todas las funciones)
echo [2] Instalación Mínima (Funciones básicas)
echo [3] Ejecutar Aplicación
echo [4] Actualizar Dependencias
echo [5] Verificar Instalación
echo [6] Salir
echo.
set /p opcion="Selecciona una opción (1-6): "

if "%opcion%"=="1" goto instalar_completo
if "%opcion%"=="2" goto instalar_minimo
if "%opcion%"=="3" goto ejecutar
if "%opcion%"=="4" goto actualizar
if "%opcion%"=="5" goto verificar
if "%opcion%"=="6" goto salir
goto menu

:instalar_completo
echo.
echo ═══════════════════════════════════════════════════════════════
echo   INSTALANDO DEPENDENCIAS COMPLETAS...
echo ═══════════════════════════════════════════════════════════════
echo.
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ ERROR: Python no está instalado o no está en PATH
    echo.
    echo Por favor instala Python desde: https://www.python.org/downloads/
    echo Asegúrate de marcar "Add Python to PATH" durante la instalación
    pause
    goto menu
)

echo ✓ Python detectado
echo.
echo Instalando paquetes...
echo.

pip install requests
pip install dnspython
pip install python-whois
pip install psutil
pip install netifaces
pip install pysnmp

echo.
echo ═══════════════════════════════════════════════════════════════
echo   ✓ INSTALACIÓN COMPLETA FINALIZADA
echo ═══════════════════════════════════════════════════════════════
echo.
pause
goto menu

:instalar_minimo
echo.
echo ═══════════════════════════════════════════════════════════════
echo   INSTALANDO DEPENDENCIAS MÍNIMAS...
echo ═══════════════════════════════════════════════════════════════
echo.
python --version >nul 2>&1
if errorlevel 1 (
    echo ❌ ERROR: Python no está instalado
    pause
    goto menu
)

echo ✓ Python detectado
echo.
echo Instalando paquetes básicos...
echo.

pip install requests

echo.
echo ═══════════════════════════════════════════════════════════════
echo   ✓ INSTALACIÓN MÍNIMA FINALIZADA
echo ═══════════════════════════════════════════════════════════════
echo.
echo NOTA: Algunas funciones avanzadas pueden no estar disponibles
echo Para instalación completa, selecciona opción 1
echo.
pause
goto menu

:ejecutar
echo.
echo ═══════════════════════════════════════════════════════════════
echo   INICIANDO APLICACIÓN...
echo ═══════════════════════════════════════════════════════════════
echo.
python network_tools.py
pause
goto menu

:actualizar
echo.
echo ═══════════════════════════════════════════════════════════════
echo   ACTUALIZANDO DEPENDENCIAS...
echo ═══════════════════════════════════════════════════════════════
echo.

pip install --upgrade requests
pip install --upgrade dnspython
pip install --upgrade python-whois
pip install --upgrade psutil
pip install --upgrade netifaces
pip install --upgrade pysnmp

echo.
echo ✓ Dependencias actualizadas
echo.
pause
goto menu

:verificar
echo.
echo ═══════════════════════════════════════════════════════════════
echo   VERIFICANDO INSTALACIÓN...
echo ═══════════════════════════════════════════════════════════════
echo.

python --version
echo.

echo Verificando módulos Python:
echo.

python -c "import requests; print('✓ requests instalado')" 2>nul || echo "❌ requests NO instalado"
python -c "import dns.resolver; print('✓ dnspython instalado')" 2>nul || echo "❌ dnspython NO instalado"
python -c "import whois; print('✓ python-whois instalado')" 2>nul || echo "❌ python-whois NO instalado"
python -c "import psutil; print('✓ psutil instalado')" 2>nul || echo "❌ psutil NO instalado"
python -c "import netifaces; print('✓ netifaces instalado')" 2>nul || echo "❌ netifaces NO instalado"
python -c "import pysnmp; print('✓ pysnmp instalado')" 2>nul || echo "❌ pysnmp NO instalado"

echo.
echo ═══════════════════════════════════════════════════════════════
pause
goto menu

:salir
echo.
echo Gracias por usar Navaja Suiza del Networking
echo.
exit
