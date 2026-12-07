@echo off
setlocal
if defined DEOBF_PYTHON (
    "%DEOBF_PYTHON%" "%~dp0..\jni\jnirev_emu.py" %*
) else (
    python "%~dp0..\jni\jnirev_emu.py" %*
)
exit /b %errorlevel%
