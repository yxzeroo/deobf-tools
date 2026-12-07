@echo off
rem Resolves a JDK 21+ java.exe into %DEOBF_JAVA_BIN% with zero machine-specific hardcodes.
set "DEOBF_JAVA_BIN="

if defined DEOBF_JAVA if exist "%DEOBF_JAVA%" (
    set "DEOBF_JAVA_BIN=%DEOBF_JAVA%"
    exit /b 0
)

if defined JAVA_HOME if exist "%JAVA_HOME%\bin\java.exe" (
    call :check_java "%JAVA_HOME%\bin\java.exe"
    if defined DEOBF_JAVA_BIN exit /b 0
)

for /f "delims=" %%J in ('where java.exe 2^>nul') do (
    call :check_java "%%J"
    if defined DEOBF_JAVA_BIN exit /b 0
)

for %%R in ("C:\Program Files\Java" "C:\Program Files\Eclipse Adoptium" "C:\Program Files\Microsoft") do (
    if exist "%%~R" (
        for /d %%D in ("%%~R\*") do (
            if exist "%%D\bin\java.exe" (
                call :check_java "%%D\bin\java.exe"
                if defined DEOBF_JAVA_BIN exit /b 0
            )
        )
    )
)

echo [deobf-tools] ERROR: JDK 21+ java.exe not found. Set JAVA_HOME or DEOBF_JAVA to a JDK 21+ runtime. 1>&2
exit /b 1

:check_java
set "_cand=%~1"
set "_ver="
for /f "usebackq tokens=3" %%V in (`""%_cand%" -version 2>&1"`) do (
    if not defined _ver set "_ver=%%~V"
)
if not defined _ver exit /b 0
for /f "tokens=1 delims=." %%M in ("%_ver%") do set "_maj=%%M"
if not defined _maj exit /b 0
set /a "_maj_num=_maj" 2>nul
if %_maj_num% GEQ 21 set "DEOBF_JAVA_BIN=%_cand%"
exit /b 0
