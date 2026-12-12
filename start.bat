@echo off
setlocal
cd /d "%~dp0"

where py >nul 2>nul
if not errorlevel 1 (
    set "PYTHON_EXE=py"
    set "PYTHON_ARGS=-3"
) else (
    where python >nul 2>nul
    if not errorlevel 1 (
        set "PYTHON_EXE=python"
    ) else if exist "%ProgramFiles%\Python312\python.exe" (
        set "PYTHON_EXE=%ProgramFiles%\Python312\python.exe"
    ) else (
        echo Python 3.10 or newer was not found. Install Python and retry.
        pause
        exit /b 1
    )
)

where node >nul 2>nul
if errorlevel 1 if exist "%ProgramFiles%\nodejs\node.exe" set "PATH=%ProgramFiles%\nodejs;%PATH%"

where node >nul 2>nul
if errorlevel 1 (
    echo Node.js 20 or newer was not found. Install Node.js and retry.
    pause
    exit /b 1
)

where npm >nul 2>nul
if errorlevel 1 (
    echo npm was not found. Install Node.js 20 or newer.
    pause
    exit /b 1
)

if not exist "backend\.venv\Scripts\python.exe" (
    "%PYTHON_EXE%" %PYTHON_ARGS% -m venv "backend\.venv"
    if errorlevel 1 (
        echo Could not create the backend virtual environment.
        pause
        exit /b 1
    )
)

"backend\.venv\Scripts\python.exe" -m pip install -r "backend\requirements.txt"
if errorlevel 1 (
    echo Could not install backend dependencies.
    pause
    exit /b 1
)

if not exist "frontend\node_modules" (
    pushd "frontend"
    call npm ci
    set "DEPENDENCY_STATUS=%ERRORLEVEL%"
    popd
    if not "%DEPENDENCY_STATUS%"=="0" (
        echo Could not install frontend dependencies.
        pause
        exit /b 1
    )
)

call npm --prefix "frontend" run build
if errorlevel 1 (
    echo Frontend production build failed.
    pause
    exit /b 1
)

set "FRONTEND_DIST=%CD%\frontend\dist"
start "PacketAnalyzerWeb backend" /D "%CD%\backend" "%CD%\backend\.venv\Scripts\python.exe" -m uvicorn app.main:app --host 127.0.0.1 --port 8000

powershell -NoProfile -Command "$deadline=(Get-Date).AddSeconds(60); do { try { $health=Invoke-RestMethod -Uri 'http://127.0.0.1:8000/health' -TimeoutSec 2; if ($health.status -eq 'ok') { exit 0 } } catch {}; Start-Sleep -Seconds 1 } while ((Get-Date) -lt $deadline); exit 1"
if errorlevel 1 (
    echo Backend did not become ready. Check the PacketAnalyzerWeb backend window.
    pause
    exit /b 1
)

start "" "http://127.0.0.1:8000"
echo PacketAnalyzerWeb is running at http://127.0.0.1:8000
