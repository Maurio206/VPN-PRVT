@echo off
rem Prvt-VPN starten (fragt nach Administratorrechten)
cd /d "%~dp0"
where pyw >nul 2>nul && (start "" pyw -3 "%~dp0Prvt-VPN.pyw" gui & exit /b 0)
where pythonw >nul 2>nul && (start "" pythonw "%~dp0Prvt-VPN.pyw" gui & exit /b 0)
echo Python 3 wurde nicht gefunden. Bitte von https://www.python.org/downloads/ installieren.
pause
