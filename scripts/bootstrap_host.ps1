param(
    [string]$PythonExe = "",

    [string]$VenvRoot = "",

    [switch]$PythonDependenciesOnly,

    [switch]$AgentBundlesOnly,

    [switch]$Resume
)

$ErrorActionPreference = "Stop"

$Repo = Split-Path $PSScriptRoot -Parent

if ($PythonDependenciesOnly -and $AgentBundlesOnly) {
    throw "Select at most one host repair scope."
}

# Locate a compatible Python installation.

if (-not $PythonExe) {

    $Launcher = Get-Command py.exe -ErrorAction SilentlyContinue

    if ($Launcher) {
        $Detected = & $Launcher.Source -3.13 -c `
            'import sys; print(sys.executable)'

        if ($LASTEXITCODE -eq 0) {
            $PythonExe = "$Detected".Trim()
        }
    }

    if (-not $PythonExe) {

        $Command = Get-Command python.exe `
            -ErrorAction SilentlyContinue

        if (-not $Command) {
            throw "Python 3.13 x64 is required."
        }

        $PythonExe = $Command.Source
    }
}

if (-not (Test-Path $PythonExe)) {
    throw "Python executable not found: $PythonExe"
}

function Test-PythonVersion {
    param([string]$Executable)

    & $Executable -c `
        'import sys, struct; raise SystemExit(0 if sys.version_info[:2] == (3, 13) and struct.calcsize(chr(80)) == 8 else 1)'

    if ($LASTEXITCODE -ne 0) {
        throw "Python 3.13 x64 is required."
    }
}

Test-PythonVersion $PythonExe

& $PythonExe --version

# Create or reuse a repository-local virtual environment.

if (-not $VenvRoot) {
    $VenvRoot = Join-Path $Repo ".venv"
}

$VenvRoot = [System.IO.Path]::GetFullPath($VenvRoot)

$VenvPython = Join-Path $VenvRoot "Scripts\python.exe"

if (-not (Test-Path $VenvPython)) {

    Write-Host "[CREATE] Python virtual environment"

    & $PythonExe -m venv $VenvRoot

    if ($LASTEXITCODE -ne 0) {
        throw "Virtual environment creation failed."
    }

} else {
    Write-Host "[REUSE] Python virtual environment"
}

Test-PythonVersion $VenvPython

$CanReusePython = $false
$CanReuseBundles = $false
if ($Resume) {
    Push-Location $Repo
    try {
        $Status = (& $VenvPython -m auditor.host_readiness --runtime-files) | ConvertFrom-Json
        $CanReusePython = $LASTEXITCODE -eq 0 -and $Status.python_dependencies.status -eq "ready"
        $AgentInputs = @(
            Get-Item -LiteralPath "$Repo\package-lock.json", "$Repo\package.json"
            Get-ChildItem -LiteralPath "$Repo\frida\agents" -File
        )
        $NewestInput = ($AgentInputs | Sort-Object LastWriteTimeUtc -Descending | Select-Object -First 1).LastWriteTimeUtc
        $CanReuseBundles = (
            $Status.firebase_bundle.status -eq "present" -and
            $Status.synthetic_bundle.status -eq "present" -and
            (Get-Item -LiteralPath "$Repo\frida\build\firebase_agent.bundle.js").LastWriteTimeUtc -ge $NewestInput -and
            (Get-Item -LiteralPath "$Repo\frida\build\synthetic_agent.bundle.js").LastWriteTimeUtc -ge $NewestInput
        )
    } finally {
        Pop-Location
    }
}

if (-not $AgentBundlesOnly) {
    # Install Python requirements.

    if ($CanReusePython) {
        Write-Host "[REUSE] Pinned Python dependencies"
    } else {
        Write-Host "`n[INSTALL] Python dependencies"
        & $VenvPython -m pip install -r "$Repo\requirements.txt"
        if ($LASTEXITCODE -ne 0) {
            throw "Python dependency installation failed. Check the package index and institutional network policy."
        }
    }

    & $VenvPython -m pip check

    if ($LASTEXITCODE -ne 0) {
        throw "Python dependency consistency check failed."
    }

    Write-Host "[PASS] Python dependencies"
}

if ($PythonDependenciesOnly) {
    return
}

# Locate Node and npm.

$Node = Get-Command node.exe -ErrorAction SilentlyContinue
$Npm = Get-Command npm.cmd -ErrorAction SilentlyContinue

if (-not $Node -or -not $Npm) {
    throw "Node.js and npm are required."
}

& $Node.Source --version
& $Npm.Source --version

Push-Location $Repo

try {

    if ($CanReuseBundles) {
        Write-Host "[REUSE] Current Frida agent bundles"
    } else {
        Write-Host "`n[INSTALL] Locked Node dependencies"

        & $Npm.Source ci

        if ($LASTEXITCODE -ne 0) {
            throw "Node dependency installation failed."
        }

        Write-Host "`n[BUILD] Frida agents"

        & $Npm.Source run build:frida

        if ($LASTEXITCODE -ne 0) {
            throw "Frida agent compilation failed."
        }
    }

    foreach ($Bundle in @(
        "frida\build\firebase_agent.bundle.js",
        "frida\build\synthetic_agent.bundle.js"
    )) {
        if (-not (Test-Path $Bundle)) {
            throw "Missing compiled bundle: $Bundle"
        }
    }

    if (-not $AgentBundlesOnly) {
        Write-Host "`n=== Automated tests ==="

        & $VenvPython -m unittest discover -s tests -q

        if ($LASTEXITCODE -ne 0) {
            throw "Automated tests failed."
        }
    }

} finally {
    Pop-Location
}

Write-Host "`n=== Installed Frida version ==="

& $VenvPython -c 'import frida; print(frida.__version__)'

if ($LASTEXITCODE -ne 0) {
    throw "Frida import failed."
}

Write-Host "`n[PASS] Host dependency bootstrap complete"
Write-Host "[PYTHON] $VenvPython"
