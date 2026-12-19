@echo off
chcp 65001 >nul
title SentinelPC — Monitor de Memoria y Seguridad

where python >nul 2>&1
if %errorlevel% neq 0 (
    echo [ERROR] No se encontro Python en el sistema.
    echo Instala Python 3.10 o superior desde https://www.python.org/downloads/
    pause
    exit /b 1
)

echo Iniciando SentinelPC...
python "%~dp0app.py" %*
if %errorlevel% neq 0 (
    echo.
    echo SentinelPC termino con un error (codigo %errorlevel%).
    pause
)
