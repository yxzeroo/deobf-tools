@echo off
setlocal
if defined DEOBF_PYTHON (
    "%DEOBF_PYTHON%" "%~dp0..\packer\vmp_unpack.py" %*
) else (
    python "%~dp0..\packer\vmp_unpack.py" %*
)
exit /b %errorlevel%
