param(
    [string]$PythonExe = "",
    [switch]$InstallPrerequisites
)

$ErrorActionPreference = "Stop"

function Refresh-ProcessPath {

    $MachinePath = [Environment]::GetEnvironmentVariable(
        "Path", "Machine"
    )

    $UserPath = [Environment]::GetEnvironmentVariable(
        "Path", "User"
    )

    $env:Path = (
        @(
            ($env:Path -split ";")
            ($MachinePath -split ";")
            ($UserPath -split ";")
        ) |
        Where-Object { $_ } |
        Select-Object -Unique
    ) -join ";"
}

function Add-ProcessPath {
    param([string]$Directory)

    if ($Directory -and (Test-Path $Directory)) {
        $env:Path = "$Directory;$env:Path"
    }
}

function Find-Python {

    $Candidates = @()

    if ($PythonExe) {
        $Candidates += $PythonExe
    } else {

        $Launcher = Get-Command py.exe `
            -ErrorAction SilentlyContinue

        if ($Launcher) {
            try {
                $Detected = & $Launcher.Source -3.13 -c `
                    'import sys; print(sys.executable)' 2>$null

                if ($LASTEXITCODE -eq 0) {
                    $Candidates += "$Detected".Trim()
                }
            } catch {}
        }

        $Candidates += "$env:LOCALAPPDATA\Programs\Python\Python313\python.exe"
        $Candidates += "$env:ProgramFiles\Python313\python.exe"

        $Command = Get-Command python.exe `
            -ErrorAction SilentlyContinue

        if ($Command) {
            $Candidates += $Command.Source
        }
    }

    foreach ($Candidate in $Candidates) {

        if (
            -not $Candidate -or
            $Candidate -match '\\WindowsApps\\' -or
            -not (Test-Path $Candidate)
        ) {
            continue
        }

        try {
            & $Candidate -c `
                'import sys, struct; raise SystemExit(0 if sys.version_info[:2] == (3, 13) and struct.calcsize(chr(80)) == 8 else 1)' `
                2>$null

            if ($LASTEXITCODE -eq 0) {
                return (Resolve-Path $Candidate).Path
            }
        } catch {}
    }
}

function Find-Java {

    $Candidates = @(
        $env:JAVA_HOME
        [Environment]::GetEnvironmentVariable("JAVA_HOME", "Machine")
        [Environment]::GetEnvironmentVariable("JAVA_HOME", "User")
    )

    $Command = Get-Command java.exe `
        -ErrorAction SilentlyContinue

    if ($Command) {
        $Candidates += Split-Path `
            (Split-Path $Command.Source -Parent) -Parent
    }

    foreach ($Parent in @(
        "$env:ProgramFiles\Microsoft",
        "$env:ProgramFiles\Java",
        "$env:ProgramFiles\Eclipse Adoptium"
    )) {

        if (Test-Path $Parent) {
            $Candidates += @(
                Get-ChildItem $Parent -Directory -Filter "jdk-17*" |
                Select-Object -ExpandProperty FullName
            )
        }
    }

    foreach ($Candidate in $Candidates) {

        if (-not $Candidate) {
            continue
        }

        if (
            (Test-Path "$Candidate\bin\javac.exe") -and
            (Test-Path "$Candidate\release")
        ) {

            $Release = Get-Content "$Candidate\release" -Raw

            if ($Release -match '(?m)^JAVA_VERSION="17(?:\.|")') {
                return $Candidate
            }
        }
    }
}

function Find-Node {

    $Candidates = @()

    $Command = Get-Command node.exe `
        -ErrorAction SilentlyContinue

    if ($Command) {
        $Candidates += $Command.Source
    }

    $Candidates += "$env:ProgramFiles\nodejs\node.exe"

    foreach ($Candidate in $Candidates) {

        if (-not (Test-Path $Candidate)) {
            continue
        }

        $Directory = Split-Path $Candidate -Parent

        if (-not (Test-Path "$Directory\npm.cmd")) {
            continue
        }

        $Version = & $Candidate --version

        if (
            $LASTEXITCODE -eq 0 -and
            "$Version" -match '^v(\d+)\.'
        ) {
            if ([int]$Matches[1] -ge 22) {
                return $Directory
            }
        }
    }
}

function Install-Dependency {
    param([string]$Package)

    $Winget = Get-Command winget.exe `
        -ErrorAction SilentlyContinue

    if (-not $Winget) {
        throw "WinGet unavailable. Install Windows App Installer or the missing dependencies manually."
    }

    Write-Host "[INSTALL] $Package"

    & $Winget.Source install `
        --id $Package `
        --exact `
        --source winget |
        Out-Host

    if ($LASTEXITCODE -ne 0) {
        throw ("WinGet could not install $Package (exit $LASTEXITCODE). " +
            "Review the source error above. On a managed computer, ask your IT administrator " +
            "for an approved installation of Python 3.13 x64, JDK 17, or Node.js 22+ as applicable. " +
            "Then rerun setup without -InstallPrerequisites.")
    }

    Refresh-ProcessPath
}

if ($env:PROCESSOR_ARCHITECTURE -ne "AMD64") {
    throw "Currently supported host: Windows AMD64."
}

$Python = Find-Python
$Java = Find-Java
$Node = Find-Node

if ($PythonExe -and -not $Python) {
    throw "Explicit Python executable is not compatible."
}

$Missing = @()

if (-not $Python) {
    $Missing += "Python.Python.3.13"
}

if (-not $Java) {
    $Missing += "Microsoft.OpenJDK.17"
}

if (-not $Node) {
    $Missing += "OpenJS.NodeJS.LTS"
}

if ($Missing.Count -gt 0) {

    Write-Host "`nMissing host prerequisites:"

    $Missing | ForEach-Object {
        Write-Host "  $_"
    }

    if (-not $InstallPrerequisites) {

        $Answer = Read-Host "Install missing dependencies using WinGet? [y/N]"

        if ($Answer -notmatch '^(y|yes)$') {
            throw "Prerequisite installation declined."
        }
    }

    foreach ($Package in $Missing) {
        Install-Dependency $Package
    }

    $Python = Find-Python
    $Java = Find-Java
    $Node = Find-Node
}

if (-not $Python -or -not $Java -or -not $Node) {
    throw "Host prerequisites still unresolved. Restart PowerShell and retry setup."
}

$env:JAVA_HOME = $Java
$env:AUDIT_BOOTSTRAP_PYTHON = $Python

Add-ProcessPath "$Java\bin"
Add-ProcessPath $Node

Write-Host "[PASS] Compatible Python found"
& $Python --version

Write-Host "[PASS] Compatible JDK found"
Write-Host "[JAVA_HOME] $Java"

Write-Host "[PASS] Compatible Node.js found"
& "$Node\node.exe" --version
& "$Node\npm.cmd" --version

Write-Host "[PASS] Host prerequisites ready"
