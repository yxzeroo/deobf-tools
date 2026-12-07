@echo off
setlocal
if defined DEOBF_PYTHON (
    "%DEOBF_PYTHON%" "%~dp0..\jni\jnirev_lift.py" %*
) else (
    python "%~dp0..\jni\jnirev_lift.py" %*
)
exit /b %errorlevel%
