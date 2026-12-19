@echo off
setlocal
set "ROOT=%~dp0.."
echo Building "%ROOT%\src\wxp2p_bridge.dll" ...
g++ -shared -O2 -static -o "%ROOT%\src\wxp2p_bridge.dll" "%ROOT%\src\wxp2p_bridge.cpp"
if %errorlevel% neq 0 (
    echo [ERROR] Build failed. Ensure MinGW-w64 g++ is in PATH.
    exit /b %errorlevel%
)
echo [OK] Built "%ROOT%\src\wxp2p_bridge.dll"
