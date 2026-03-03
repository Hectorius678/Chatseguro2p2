@echo off
echo ========================================
echo  CONFIGURADOR DE FIREWALL
echo  Chat P2P Seguro
echo ========================================
echo.

NET SESSION >nul 2>&1
if %errorLevel% neq 0 (
    echo [ERROR] Este script requiere permisos de Administrador
    echo.
    echo Por favor:
    echo 1. Haz clic derecho en este archivo
    echo 2. Selecciona "Ejecutar como administrador"
    echo.
    pause
    exit /b 1
)

echo [INFO] Permisos de Administrador detectados
echo.
echo Configurando reglas de firewall...
echo.

REM Eliminar reglas antiguas si existen
netsh advfirewall firewall delete rule name="Chat P2P UDP" >nul 2>&1
netsh advfirewall firewall delete rule name="Chat P2P TCP" >nul 2>&1

REM Crear nueva regla UDP (Puerto 50000)
echo [1/2] Configurando puerto UDP 50000 (Descubrimiento P2P)...
netsh advfirewall firewall add rule name="Chat P2P UDP" dir=in action=allow protocol=UDP localport=50000 >nul

if %errorLevel% equ 0 (
    echo [OK] Puerto UDP 50000 configurado
) else (
    echo [ERROR] Fallo al configurar puerto UDP
)

REM Crear nueva regla TCP (Puerto 13000)
echo [2/2] Configurando puerto TCP 13000 (Interfaz Web)...
netsh advfirewall firewall add rule name="Chat P2P TCP" dir=in action=allow protocol=TCP localport=13000 >nul

if %errorLevel% equ 0 (
    echo [OK] Puerto TCP 13000 configurado
) else (
    echo [ERROR] Fallo al configurar puerto TCP
)

echo.
echo ========================================
echo  CONFIGURACION COMPLETADA
echo ========================================
echo.
echo Las siguientes reglas fueron creadas:
echo.

netsh advfirewall firewall show rule name="Chat P2P UDP"
echo.
netsh advfirewall firewall show rule name="Chat P2P TCP"
echo.

echo Ahora puedes ejecutar el chat con: iniciar.bat
echo.
pause
