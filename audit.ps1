param(
    [string]$Apk = "",
    [string]$Package = "",

    [ValidateSet("static", "live", "synthetic")]
    [string]$Mode = "live",

    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Name = "PushPrivacy-Audit",

    [ValidateRange(5554, 5584)]
    [int]$Port = 5556,

    [string]$SdkRoot = "",
    [string]$Config = "",
    [string]$Maestro = "",

    [ValidateSet("plaintext", "minimal")]
    [string]$Variant = "plaintext",

    [ValidateSet("foreground", "background", "unknown")]
    [string]$State = "background",

    [ValidateRange(5, 1800)]
    [int]$ObserveSeconds,

    [switch]$Ready,

    [switch]$NoAutoSetup,

    [switch]$Headless,

    [switch]$InstallPrerequisites,

    [string]$AppHomepage = "",
    [string]$ApkSource = ""
)

$ErrorActionPreference = "Stop"

$Repo = $PSScriptRoot

if (
    ([bool]$Apk -and [bool]$Package) -or
    (-not $Apk -and -not $Package)
) {
    throw "Specify exactly one of -Apk or -Package."
}

if ($Port % 2 -ne 0) {
    throw "Emulator port must be even."
}

$Python = Join-Path $Repo ".venv\Scripts\python.exe"



$Arguments = @(
    "-m", "auditor.audit",
    "--mode", $Mode,
    "--name", $Name,
    "--variant", $Variant,
    "--state", $State
)

if ($Apk) {
    $ApkPath = (Resolve-Path -LiteralPath $Apk).Path
    if (-not (Test-Path -LiteralPath $ApkPath -PathType Leaf) -or
        [IO.Path]::GetExtension($ApkPath) -ne ".apk") {
        throw "Provide an existing single .apk file."
    }
    $Arguments += @(
        "--apk", $ApkPath
    )
} else {
    $Arguments += @("--package", $Package)
}

if ($AppHomepage) {
    $Arguments += @("--app-homepage", $AppHomepage)
}
if ($ApkSource) {
    $Arguments += @("--apk-source", $ApkSource)
}

if ($Config) {
    $Arguments += @(
        "--config", (Resolve-Path $Config).Path
    )
}

if ($Maestro) {
    $Arguments += @("--maestro", $Maestro)
}

if ($PSBoundParameters.ContainsKey("ObserveSeconds")) {
    $Arguments += @(
        "--observe-seconds", "$ObserveSeconds"
    )
}

if ($Ready) {
    $Arguments += "--ready"
}

$NeedsDevice = ($Mode -ne "static" -or -not $Apk)

if ($NeedsDevice) {

    if (Test-Path $Python) {
        Push-Location $Repo
        try {
            $HostStatus = (& $Python -m auditor.host_readiness --runtime-files) | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0 -or -not $HostStatus) {
                throw "Could not assess the audit Python environment."
            }
            $RepairPython = $HostStatus.python_dependencies.status -ne "ready"
            $RepairBundle = (
                ($Mode -ne "static" -and $HostStatus.firebase_bundle.status -ne "present") -or
                ($Mode -eq "synthetic" -and $HostStatus.synthetic_bundle.status -ne "present")
            )
            if ($RepairPython -or $RepairBundle) {
                if ($NoAutoSetup) {
                    throw "Host dependencies or Frida bundle need attention. Run the host-readiness check for details."
                }
                if ($RepairPython) {
                    & "$Repo\scripts\bootstrap_host.ps1" -PythonExe $Python -PythonDependenciesOnly
                }
                if ($RepairBundle) {
                    & "$Repo\scripts\bootstrap_host.ps1" -PythonExe $Python -AgentBundlesOnly
                }
                $HostStatus = (& $Python -m auditor.host_readiness --runtime-files) | ConvertFrom-Json
                if (
                    $LASTEXITCODE -ne 0 -or $HostStatus.python_dependencies.status -ne "ready" -or
                    ($Mode -ne "static" -and $HostStatus.firebase_bundle.status -ne "present") -or
                    ($Mode -eq "synthetic" -and $HostStatus.synthetic_bundle.status -ne "present")
                ) {
                    throw "Required host dependencies or Frida bundle remain unavailable."
                }
            }
        } finally {
            Pop-Location
        }
    }

    if ($Apk -and (Test-Path $Python)) {
        $PreflightArgs = @("-m", "auditor.apk_preflight", $ApkPath)
        $ManagedManifest = Join-Path $Repo "tools\avds\$Name.avd\audit-environment.json"
        if (Test-Path $ManagedManifest) {
            $Managed = Get-Content -LiteralPath $ManagedManifest -Raw | ConvertFrom-Json
            $PreflightArgs += @("--api", "$($Managed.android_api)")
        }
        if ($Mode -eq "synthetic") {
            $PreflightArgs += "--synthetic"
        }
        Push-Location $Repo
        try {
            & $Python @PreflightArgs
            if ($LASTEXITCODE -ne 0) {
                throw "APK preflight failed. Review the diagnostic above."
            }
        } finally {
            Pop-Location
        }
    }

    if (-not $SdkRoot) {

        $Manifest = Join-Path $Repo `
            "tools\bootstrap\$Name.environment.json"

        if (Test-Path $Manifest) {

            $Environment = Get-Content $Manifest -Raw |
                ConvertFrom-Json

            $SdkRoot = $Environment.android_sdk_root
        }
    }

    if (-not $SdkRoot) {

        if ($env:ANDROID_HOME) {
            $SdkRoot = $env:ANDROID_HOME
        } elseif ($env:ANDROID_SDK_ROOT) {
            $SdkRoot = $env:ANDROID_SDK_ROOT
        } else {
            $SdkRoot = "$env:LOCALAPPDATA\Android\Sdk"
        }
    }

    $Adb = Join-Path $SdkRoot "platform-tools\adb.exe"

    if (-not $PSBoundParameters.ContainsKey("Port") -and (Test-Path $Python) -and (Test-Path $Adb)) {
        Push-Location $Repo
        try {
            $Selection = & $Python -m auditor.environment --sdk-root $SdkRoot --select-port $Name
            if ($LASTEXITCODE -ne 0) {
                throw "Automatic emulator selection failed. Review the discovery diagnostics."
            }
            $Port = [int]$Selection
        } finally {
            Pop-Location
        }
    }
    $Serial = "emulator-$Port"

    $Lock = Join-Path $Repo "runs\$Serial.lock"

    if (Test-Path $Lock) {
        throw "Another experiment may be active on $Serial."
    }

    $Manifest = Join-Path $Repo `
        "tools\bootstrap\$Name.environment.json"

    $Existing = $null

    if (Test-Path $Manifest) {
        $Existing = Get-Content $Manifest -Raw |
            ConvertFrom-Json
    }

    $EnvironmentReady = $false

    if (
        (Test-Path $Python) -and
        (Test-Path $Adb)
    ) {

        Push-Location $Repo

        try {

            $ReadinessArgs = @(
                "-m", "auditor.device_readiness",
                "--device", $Serial, "--name", $Name, "--adb", $Adb
            )
            if (-not $NoAutoSetup) {
                $ReadinessArgs += "--repair"
            }
            & $Python @ReadinessArgs
            $ReadinessStatus = $LASTEXITCODE
            $ManagedManifest = Join-Path $Repo "tools\avds\$Name.avd\audit-environment.json"
            if (
                $ReadinessStatus -eq 2 -and -not $NoAutoSetup -and
                (Test-Path $ManagedManifest) -and
                (Test-Path (Join-Path $SdkRoot "emulator\emulator.exe"))
            ) {
                . "$Repo\scripts\device_lock.ps1"
                $DeviceLock = Enter-AuditDeviceLock -Repo $Repo -Serial $Serial
                try {
                    & "$Repo\scripts\start_avd.ps1" -Name $Name -Port $Port -SdkRoot $SdkRoot -Headless:$Headless
                } finally {
                    Exit-AuditDeviceLock $DeviceLock
                }
                & $Python @ReadinessArgs
                $ReadinessStatus = $LASTEXITCODE
            }
            $EnvironmentReady = ($ReadinessStatus -eq 0)
            if ($ReadinessStatus -notin @(0, 2) -and -not $NoAutoSetup) {
                throw "Selected emulator needs attention. Review the readiness diagnostics before running setup.ps1."
            }

        } finally {
            Pop-Location
        }
    }

    if (-not $EnvironmentReady) {

        if ($NoAutoSetup) {
            throw "Environment not ready. Run setup.ps1."
        }

        Write-Host "`n[SETUP] Preparing managed research emulator"

        $Options = @{
            Name = $Name
            Port = $Port
            SdkRoot = $SdkRoot
            Headless = [bool]$Headless
            InstallPrerequisites = [bool]$InstallPrerequisites
        }

        if ($Existing) {

            $Options["Api"] = [int]$Existing.android_api
            $Options["RamMB"] = [int]$Existing.ram_mb
            $Options["Cores"] = [int]$Existing.cpu_cores
            $Options["StorageGB"] = [int]$Existing.storage_gb
            $Options["Profile"] = $Existing.device_profile
        }
        if ($Apk) {
            $Options["PreflightApk"] = $ApkPath
            $Options["Synthetic"] = ($Mode -eq "synthetic")
        }

        & "$Repo\setup.ps1" @Options

        if (-not (Test-Path $Python) -or -not (Test-Path $Adb)) {
            throw "Automatic setup did not produce required tools."
        }
    }

    $Arguments += @("--device", $Serial, "--adb", $Adb)
}

if (-not (Test-Path $Python)) {
    throw "Python environment missing. Follow README setup instructions."
}

Push-Location $Repo

try {

    & $Python @Arguments

    $Status = $LASTEXITCODE

} finally {
    Pop-Location
}

exit $Status
