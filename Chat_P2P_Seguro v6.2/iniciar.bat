@echo off
chcp 65001 >nul 2>&1
color 0B
cls

echo.
echo  ███████╗ ██╗   ██╗ █████╗ ██████╗ ██████╗ ██╗ █████╗ ███╗   ██╗███████╗███████╗
echo ██╔════╝ ██║   ██║██╔══██╗██╔══██╗██╔══██╗██║██╔══██╗████╗  ██║██╔════╝██╔════╝
echo ██║  ███╗██║   ██║███████║██████╔╝██║  ██║██║███████║██╔██╗ ██║█████╗  ███████╗
echo ██║   ██║██║   ██║██╔══██║██╔══██╗██║  ██║██║██╔══██║██║╚██╗██║██╔══╝  ╚════██║
echo ╚██████╔╝╚██████╔╝██║  ██║██║  ██║██████╔╝██║██║  ██║██║ ╚████║███████╗███████║
echo  ╚═════╝  ╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝ ╚═╝╚═╝  ╚═╝╚═╝  ╚═══╝╚══════╝╚══════╝
echo.
echo ██╗  ██╗    ███████╗    
echo ██║  ██║    ██╔════╝        H A C K E R   E D I T I O N
echo ███████║    █████╗      
echo ██╔══██║    ██╔══╝      
echo ██║  ██║ ██╗███████╗ ██╗
echo ╚═╝  ╚═╝ ╚═╝╚══════╝ ╚═╝
echo.
echo ═══════════════════════════════════════════════════════════════════════════════
echo                       CHAT P2P SEGURO v6.0 - LAUNCHER
echo ═══════════════════════════════════════════════════════════════════════════════
echo.

REM Verificar si Python está instalado
python --version >nul 2>&1
if errorlevel 1 (
    color 0C
    echo [ERROR] Python no está instalado o no está en el PATH
    echo.
    echo Instala Python desde: https://www.python.org/downloads/
    echo.
    pause
    exit /b 1
)

echo [1/3] Verificando dependencias...
pip show flask >nul 2>&1
if errorlevel 1 (
    echo [INFO] Instalando dependencias...
    pip install -r requirements.txt
) else (
    echo [OK] Dependencias ya instaladas
)

echo.
echo [2/3] Verificando firewall...
echo IMPORTANTE: Si Windows Firewall pregunta, PERMITIR el acceso
echo.

echo [3/3] Iniciando servidor GUARDIANES H.E...
echo.
echo ═══════════════════════════════════════════════════════════════════════════════
echo.

python app_improved.py

if errorlevel 1 (
    color 0C
    echo.
    echo ═══════════════════════════════════════════════════════════════════════════════
    echo [ERROR] El servidor se cerró con errores
    echo ═══════════════════════════════════════════════════════════════════════════════
)

echo.
pause
