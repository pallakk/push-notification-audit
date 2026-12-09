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
    [string]$ApkSource = "",

    [ValidateSet("emulator", "physical")]
    [string]$DeviceType = "emulator",

    [string]$Device = "",
    [switch]$AuthorizePhysical,
    [switch]$ProvisionPhysical,
    [string]$ListenerApk = "",
    [string]$Inputs = "",
    [switch]$EnterInputs,
    [switch]$PrivateReport,
    [switch]$NoPrivateReport,
    [switch]$Explore,
    [ValidateSet("messaging", "custom_inputs", "exploratory")]
    [string]$ExperimentType = "",
    [ValidateSet("manual", "scheduled", "passive")]
    [string]$TriggerType = "",

    [ValidateSet("auto", "host", "swiftshader")]
    [string]$Gpu = "auto",

    [ValidateRange(60, 900)]
    [int]$BootTimeoutSeconds = 300,

    [ValidateSet(30, 34)]
    [int]$Api = 34,
    [ValidateRange(1536, 8192)]
    [int]$RamMB = 4096,
    [ValidateRange(2, 8)]
    [int]$Cores = 4,
    [ValidateRange(4, 64)]
    [int]$StorageGB = 8,
    [string]$Profile = "pixel_5"
)

$ErrorActionPreference = "Stop"

$Repo = $PSScriptRoot
$AuditStartedAt = [DateTime]::UtcNow.ToString("o")
$PreparationStage = "host_preparation"
$PreparedId = $null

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
    "--variant", $Variant,
    "--state", $State
)

try {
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
if ($Inputs) {
    $Arguments += @("--inputs", (Resolve-Path -LiteralPath $Inputs).Path)
}
if ($EnterInputs) {
    $Arguments += "--enter-inputs"
}
if ($PrivateReport) {
    $Arguments += "--private-report"
}
if ($NoPrivateReport) {
    $Arguments += "--no-private-report"
}
if ($Explore) {
    $Arguments += "--explore"
}
if ($ExperimentType) {
    $Arguments += @("--experiment-type", $ExperimentType)
}
if ($TriggerType) {
    $Arguments += @("--trigger-type", $TriggerType)
}

$NeedsDevice = ($Mode -ne "static" -or -not $Apk)

if ($Apk -and $NeedsDevice) {
    if (-not (Test-Path $Python) -and -not $NoAutoSetup) {
        $HostOptions = @{ HostOnly = $true; InstallPrerequisites = [bool]$InstallPrerequisites }
        if ($SdkRoot) { $HostOptions["SdkRoot"] = $SdkRoot }
        & "$Repo\setup.ps1" @HostOptions
    }
    if (Test-Path $Python) {
        Push-Location $Repo
        try {
            $RuntimeFiles = (& $Python -m auditor.host_readiness --runtime-files) | ConvertFrom-Json
            if ($RuntimeFiles.python_dependencies.status -ne "ready" -and -not $NoAutoSetup) {
                & "$Repo\scripts\bootstrap_host.ps1" -PythonExe $Python -PythonDependenciesOnly
            }
            $PreparationStage = "compatibility"
            $PreparedOutput = & $Python @Arguments --prepare-only
            $PrepareStatus = $LASTEXITCODE
            $PreparedOutput | Write-Host
            if ($PrepareStatus -ne 0) { exit $PrepareStatus }
            $PreparedId = ($PreparedOutput | Where-Object { $_ -match '^\[ATTEMPT\] ' }) -replace '^\[ATTEMPT\] ', ''
            if ("$PreparedId" -notmatch '^\d{8}T\d{6}Z_[a-f0-9]{10}$') {
                throw "The APK analysis did not produce a prepared attempt ID."
            }
            $PreparedRecord = Get-Content -LiteralPath (Join-Path $Repo "results\unified\$PreparedId\attempt.json") -Raw | ConvertFrom-Json
            $Arguments += @("--resume-attempt", $PreparedId)
        } finally {
            Pop-Location
        }
    }
}

if ($DeviceType -eq "physical") {
    if (-not $Device -or -not $AuthorizePhysical -or $Mode -ne "live") {
        throw "Physical audits require -Mode live, an explicit USB -Device serial, and -AuthorizePhysical."
    }
    $Arguments += @("--device-type", "physical", "--device", $Device, "--authorize-physical")
    if ($ProvisionPhysical) {
        $Arguments += "--provision-physical"
    }
    if ($ListenerApk) {
        $Arguments += @("--listener-apk", (Resolve-Path -LiteralPath $ListenerApk).Path)
    }
    if ($SdkRoot) {
        $Arguments += @("--adb", (Join-Path $SdkRoot "platform-tools\adb.exe"))
    }
} elseif ($Device -or $AuthorizePhysical -or $ProvisionPhysical -or $ListenerApk) {
    throw "Physical selection options require -DeviceType physical."
} elseif ($NeedsDevice) {
    $PreparationStage = "host_preparation"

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

    $PreparationStage = "compatibility"
    $MinimumApi = [int]$PreparedRecord.apk_requirements.min_api
    if ($PreparedId -and -not $PSBoundParameters.ContainsKey("Name") -and
        -not $PSBoundParameters.ContainsKey("Port") -and (Test-Path $Python)) {
        $ChoiceArgs = @("-m", "auditor.environment", "--sdk-root", $SdkRoot, "--choose-managed",
                        "--minimum-api", "$MinimumApi")
        if ($PSBoundParameters.ContainsKey("Api")) {
            $ChoiceArgs += @("--requested-api", "$Api")
        }
        foreach ($NativeAbi in $PreparedRecord.apk_requirements.native_abis) {
            $ChoiceArgs += @("--native-abi", "$NativeAbi")
        }
        Push-Location $Repo
        try {
            $Choice = (& $Python @ChoiceArgs) | ConvertFrom-Json
            if ($LASTEXITCODE -ne 0 -or -not $Choice) {
                throw "No compatible managed emulator could be selected. Review the APK requirements."
            }
            $Name = $Choice.name
            $Api = [int]$Choice.api
        } finally {
            Pop-Location
        }
    }
    $ManagedManifest = Join-Path $Repo "tools\avds\$Name.avd\audit-environment.json"
    if (Test-Path $ManagedManifest) {
        $Managed = Get-Content -LiteralPath $ManagedManifest -Raw | ConvertFrom-Json
        $Requested = @{ Api = @($Api, $Managed.android_api); RamMB = @($RamMB, $Managed.ram_mb)
                        Cores = @($Cores, $Managed.cpu_cores); StorageGB = @($StorageGB, $Managed.storage_gb)
                        Profile = @($Profile, $Managed.device_profile) }
        foreach ($Field in $Requested.Keys) {
            if ($PSBoundParameters.ContainsKey($Field) -and $Requested[$Field][0] -ne $Requested[$Field][1]) {
                throw "Managed AVD $Name has a different $Field. Choose a new -Name to request different specifications."
            }
        }
        $Api = [int]$Managed.android_api
    }
    if ($MinimumApi -gt $Api) {
        throw "APK requires Android API $MinimumApi and $Name uses API $Api. Choose a compatible managed AVD or an authorized already-rooted ARM64 research phone."
    }
    Write-Host "[SELECT] Managed AVD $Name (Android API $Api)"
    $PreparationStage = "environment"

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
                    $PreparationStage = "emulator_startup"
                    & "$Repo\scripts\start_avd.ps1" -Name $Name -Port $Port -SdkRoot $SdkRoot `
                        -Headless:$Headless -Gpu $Gpu -BootTimeoutSeconds $BootTimeoutSeconds -DeviceLock $DeviceLock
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
            throw "Selected emulator is not ready. Retry audit.ps1 without -NoAutoSetup to resume or repair it. Use setup.ps1 for initial preparation."
        }

        Write-Host "`n[SETUP] Preparing managed research emulator"
        $PreparationStage = "emulator_provisioning"

        $Options = @{
            Name = $Name
            Port = $Port
            SdkRoot = $SdkRoot
            Headless = [bool]$Headless
            Gpu = $Gpu
            BootTimeoutSeconds = $BootTimeoutSeconds
            Api = $Api
            RamMB = $RamMB
            Cores = $Cores
            StorageGB = $StorageGB
            Profile = $Profile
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
$Arguments += @("--name", $Name)

if (-not (Test-Path $Python)) {
    throw "Python environment missing. Follow README setup instructions."
}

} catch {
    $Reason = $_.Exception.Message
    if ((Test-Path $Python) -and $ApkPath -and (Test-Path -LiteralPath $ApkPath -PathType Leaf)) {
        Push-Location $Repo
        try {
            $FailureArgs = @("-m", "auditor.audit", "--apk", $ApkPath, "--mode", $Mode,
                             "--preparation-failed", $Reason, "--preparation-stage", $PreparationStage)
            if ($PreparedId) { $FailureArgs += @("--resume-attempt", $PreparedId) }
            & $Python @FailureArgs
        } finally {
            Pop-Location
        }
    } else {
        $RunId = [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssZ") + "_" + [guid]::NewGuid().ToString("N").Substring(0, 10)
        $Output = Join-Path $Repo "results\unified\$RunId"
        New-Item -ItemType Directory -Path $Output -ErrorAction Stop | Out-Null
        $Next = "Review the setup error and use audit.ps1 to retry the selected managed emulator."
        @{
            attempt_schema_version = 1
            run_id = $RunId
            mode = $Mode
            package = $Package
            stage = "environment"
            status = "device_unavailable"
            dynamic_evaluation = "not_evaluated"
            diagnostics = @($Reason)
            next_action = $Next
            started_at = $AuditStartedAt
            finished_at = [DateTime]::UtcNow.ToString("o")
        } | ConvertTo-Json | Set-Content -LiteralPath (Join-Path $Output "attempt.json") -Encoding UTF8
        if ($Mode -ne "static") {
            "<!doctype html><html lang='en'><meta charset='utf-8'><title>Audit preparation failed</title><h1>Audit preparation failed</h1><p>Dynamic evaluation was not performed. See the private attempt.json for local diagnostics.</p><p>$Next</p></html>" |
                Set-Content -LiteralPath (Join-Path $Output "dynamic_report.html") -Encoding UTF8
            Write-Host "[REPORT] $Output\dynamic_report.html"
        }
    }
    Write-Error $Reason -ErrorAction Continue
    exit 2
}

Push-Location $Repo

try {

    & $Python @Arguments

    $Status = $LASTEXITCODE

} finally {
    Pop-Location
}

exit $Status
