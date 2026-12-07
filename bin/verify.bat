@echo off
setlocal
call "%~dp0_find_java.bat" || exit /b 1
"%DEOBF_JAVA_BIN%" -jar "%~dp0verify-tools.jar" %*
exit /b %errorlevel%
