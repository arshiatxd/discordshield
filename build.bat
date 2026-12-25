@echo off
setlocal
cd /d "%~dp0"

set /p APP_VERSION=<VERSION
if not defined APP_VERSION set "APP_VERSION=2.0.4"

echo [1/5] Publishing Discord Shield v%APP_VERSION% x64 binaries...
if exist "publish\Core" rmdir /s /q "publish\Core"
dotnet publish "src\DiscordTunnel.csproj" -c Release -r win-x64 --self-contained false -o "publish"
if errorlevel 1 (
    echo Publish failed.
    exit /b %errorlevel%
)

echo [2/5] Compiling uninstaller...
set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
if not exist "%CSC%" (
    echo .NET Framework 4.0 csc.exe not found: %CSC%
    exit /b 1
)
"%CSC%" /nologo /target:winexe /platform:anycpu /optimize+ /win32icon:"src\app.ico" /out:"publish\Uninstall Discord Shield.exe" "installer\Uninstaller.cs"
if errorlevel 1 (
    echo Uninstaller compilation failed.
    exit /b %errorlevel%
)

echo [3/5] Checking Inno Setup compiler...
set "ISCC=%LOCALAPPDATA%\Programs\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles(x86)%\Inno Setup 6\ISCC.exe"
if not exist "%ISCC%" set "ISCC=%ProgramFiles%\Inno Setup 6\ISCC.exe"

if not exist "%ISCC%" (
    echo Inno Setup 6 compiler not found. Published binaries are available in the publish folder.
    endlocal
    exit /b 0
)

echo [4/5] Compiling installer wizard...
if not exist "releases" mkdir "releases"
"%ISCC%" /DMyAppVersion=%APP_VERSION% "installer\DiscordShield_Installer.iss"
if errorlevel 1 (
    echo Installer compilation failed.
    exit /b %errorlevel%
)
echo Build and packaging completed successfully. Output: releases\Discord Shield Setup.exe

echo [5/5] Copying installer to the desktop...
call :copy_to_desktop

endlocal
exit /b 0

:copy_to_desktop
set "DESKTOP_DIR="
for /f "usebackq delims=" %%D in (`powershell -NoProfile -Command "[Environment]::GetFolderPath('Desktop')"`) do set "DESKTOP_DIR=%%D"
if not defined DESKTOP_DIR set "DESKTOP_DIR=%USERPROFILE%\Desktop"
if not exist "%DESKTOP_DIR%\" (
    echo Warning: desktop folder not found: %DESKTOP_DIR%
    exit /b 0
)
copy /Y "releases\Discord Shield Setup.exe" "%DESKTOP_DIR%\Discord Shield Setup.exe" >nul
if errorlevel 1 (
    echo Warning: could not copy installer to the desktop.
) else (
    echo Installer copied to: %DESKTOP_DIR%\Discord Shield Setup.exe
)
exit /b 0
