@echo off
setlocal

set "VCVARS="
if exist "%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" (
    for /f "usebackq tokens=*" %%i in (`"%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe" -latest -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do (
        if exist "%%i\VC\Auxiliary\Build\vcvars64.bat" set "VCVARS=%%i\VC\Auxiliary\Build\vcvars64.bat"
    )
)
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\18\Community\VC\Auxiliary\Build\vcvars64.bat"
)
if not defined VCVARS if exist "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat" (
    set "VCVARS=C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
)

if not defined VCVARS (
    echo [ERROR] Could not locate Visual Studio C++ x64 build tools ^(vcvars64.bat^).
    exit /b 1
)

call "%VCVARS%" >nul
if errorlevel 1 exit /b 1

if not exist build mkdir build

where python >nul 2>&1
if not errorlevel 1 (
    echo [fix] Generating WTSAPI32 export proxy stubs...
    python fix\gen_wts_proxy.py
    if errorlevel 1 exit /b 1
) else (
    if not exist fix\wts_exports.asm (
        echo [ERROR] Python 3 not found and pre-generated fix\wts_exports.asm is missing.
        exit /b 1
    )
    echo [fix] Python not found ??? using pre-generated WTSAPI32 proxy stubs.
)

echo [fix] Compiling version resource...
rc.exe /nologo /fo build\version.res fix\version.rc
if errorlevel 1 exit /b 1

echo [fix] Assembling wts_exports.asm...
ml64.exe /nologo /c /Fo build\wts_exports.obj fix\wts_exports.asm
if errorlevel 1 exit /b 1

echo [fix] Compiling build\wtsapi32.dll (x64, C++20, /O2)...
cl.exe /nologo /std:c++20 /EHsc /O2 /W3 /LD /MT /DUNICODE /D_UNICODE ^
    /Fo:build\ /Fe:build\wtsapi32.dll ^
    fix\dllmain.cpp build\wts_exports.obj build\version.res ^
    /link /DEF:fix\wts_exports.def kernel32.lib user32.lib

if errorlevel 1 (
    echo [ERROR] Fix DLL build failed!
    exit /b 1
)

echo [fix] SUCCESS: build\wtsapi32.dll
exit /b 0
