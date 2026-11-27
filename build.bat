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

echo [build] Compiling aco-diag.exe (x64, C++20, /O2)...
cl.exe /nologo /MP /std:c++20 /EHsc /O2 /W3 /DUNICODE /D_UNICODE ^
    /Fo:build\ /Fe:build\aco-diag.exe ^
    src\main.cpp src\sysinfo.cpp src\pe_info.cpp src\monitor.cpp src\etw_wpr.cpp src\report.cpp ^
    advapi32.lib psapi.lib shell32.lib user32.lib powrprof.lib tdh.lib

if errorlevel 1 (
    echo [ERROR] Build failed!
    exit /b 1
)

echo [build] SUCCESS: build\aco-diag.exe
exit /b 0
