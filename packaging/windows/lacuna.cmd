@echo off
setlocal DisableDelayedExpansion
"%~dp0Lacuna.exe" %*
exit /b %errorlevel%
