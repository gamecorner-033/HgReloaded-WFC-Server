@echo off
:: Self-elevate to Administrator to add Windows Firewall inbound rules for HgReloaded WFC Server
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo Requesting Administrator privileges to configure Windows Firewall...
    powershell -NoProfile -Command "Start-Process -FilePath '%~f0' -Verb RunAs"
    exit /b
)

echo Configuring Windows Firewall inbound rules for HgReloaded WFC Server...
netsh advfirewall firewall delete rule name="HgReloaded WFC Server (TCP)" >nul 2>&1
netsh advfirewall firewall delete rule name="HgReloaded WFC Server (UDP)" >nul 2>&1

netsh advfirewall firewall add rule name="HgReloaded WFC Server (TCP)" dir=in action=allow protocol=TCP localport=80,28910,29900,29901,29920 profile=private,public
netsh advfirewall firewall add rule name="HgReloaded WFC Server (UDP)" dir=in action=allow protocol=UDP localport=53,27900,27901 profile=private,public

if %errorlevel% equ 0 (
    echo.
    echo Firewall rules added cleanly for Private and Public profiles!
) else (
    echo.
    echo Failed to add firewall rules ^(errorlevel %errorlevel%^).
)
pause
