@echo off
chcp 65001 >nul
title Navaja Suiza del Networking
color 0A

echo.
echo ═══════════════════════════════════════════════════════════════
echo     ⚡ NAVAJA SUIZA DEL NETWORKING ⚡
echo     Herramientas Profesionales de Análisis de Redes
echo ═══════════════════════════════════════════════════════════════
echo.
echo Iniciando aplicación...
echo.

python network_tools.py

if errorlevel 1 (
    echo.
    echo ═══════════════════════════════════════════════════════════════
    echo   ❌ ERROR AL INICIAR LA APLICACIÓN
    echo ═══════════════════════════════════════════════════════════════
    echo.
    echo Posibles soluciones:
    echo 1. Verifica que Python esté instalado
    echo 2. Ejecuta instalar.bat para instalar dependencias
    echo 3. Ejecuta como Administrador
    echo.
    pause
)
