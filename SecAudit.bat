@echo off
rem Abre el panel de SecAudit. Para controles completos: clic derecho > Ejecutar como administrador.
cd /d "%~dp0"
where python >nul 2>nul || (echo Necesitas Python 3.9 o superior: https://www.python.org/downloads/ & pause & exit /b 1)
python -m secaudit gui
if errorlevel 1 pause
