@echo off
rem ZSha VPN device certificate installer launcher (all Windows devices). Run as SYSTEM via LANSCOPE.
rem Usage: Install-ZShaVpnCert.cmd <p12 password>
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0Install-ZShaVpnCert.ps1" -P12Password "%~1"
set rc=%ERRORLEVEL%
del "%~f0" & exit /b %rc%
