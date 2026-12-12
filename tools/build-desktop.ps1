param(
    [ValidateSet("dev", "build")]
    [string]$Mode = "build"
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $PSScriptRoot
$frontend = Join-Path $root "frontend"
$backend = Join-Path $root "backend"
$binaryDirectory = Join-Path $frontend "src-tauri\binaries"
$binaryOutput = Join-Path $backend "dist"
$python = Join-Path $backend ".venv\Scripts\python.exe"

if (-not (Test-Path $python)) {
    $launcher = Get-Command py -ErrorAction SilentlyContinue
    if ($launcher) {
        & py -3.12 -m venv (Join-Path $backend ".venv")
    } else {
        $pythonCommand = Get-Command python -ErrorAction SilentlyContinue
        if (-not $pythonCommand) {
            throw "Python 3.12 was not found. Install Python and retry."
        }
        & python -m venv (Join-Path $backend ".venv")
    }
    if ($LASTEXITCODE -ne 0) { throw "Could not create the backend virtual environment." }
}

if (-not (Get-Command node -ErrorAction SilentlyContinue)) {
    $nodeDirectory = Join-Path $env:ProgramFiles "nodejs"
    if (Test-Path (Join-Path $nodeDirectory "node.exe")) {
        $env:PATH = "$nodeDirectory;$env:PATH"
    } else {
        throw "Node.js 20 or newer was not found."
    }
}

if ((-not (Get-Command cargo -ErrorAction SilentlyContinue)) -or (-not (Get-Command rustc -ErrorAction SilentlyContinue))) {
    throw "Rust/Cargo is required for Tauri. Install the Rust stable toolchain and MSVC C++ Build Tools, then retry."
}

Push-Location $frontend
try {
    & npm run build
    if ($LASTEXITCODE -ne 0) { throw "The frontend production build failed." }
} finally {
    Pop-Location
}

& $python -m pip install -r (Join-Path $backend "requirements-desktop.txt")
if ($LASTEXITCODE -ne 0) { throw "Could not install desktop backend dependencies." }

New-Item -ItemType Directory -Force -Path $binaryDirectory, $binaryOutput | Out-Null
$frontendDist = Join-Path $frontend "dist"
& $python -m PyInstaller `
    --noconfirm `
    --clean `
    --onefile `
    --name packet-analyzer-api `
    --paths $backend `
    --add-data "$frontendDist;frontend\dist" `
    --collect-all scapy `
    --collect-all uvicorn `
    --collect-all fastapi `
    --collect-all starlette `
    --collect-all pydantic `
    --collect-all pydantic_core `
    --collect-all dotenv `
    --distpath $binaryOutput `
    --specpath (Join-Path $backend "build\pyinstaller") `
    --workpath (Join-Path $backend "build\pyinstaller") `
    (Join-Path $backend "desktop_entry.py")
if ($LASTEXITCODE -ne 0) { throw "Could not package the FastAPI backend sidecar." }

Copy-Item `
    -Force `
    (Join-Path $binaryOutput "packet-analyzer-api.exe") `
    (Join-Path $binaryDirectory "packet-analyzer-api.exe")

Push-Location $frontend
try {
    if ($Mode -eq "dev") {
        & npm run tauri -- dev
    } else {
        & npm run tauri -- build
    }
    if ($LASTEXITCODE -ne 0) { throw "The Tauri $Mode command failed." }
} finally {
    Pop-Location
}
