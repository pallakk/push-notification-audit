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

    [switch]$InstallPrerequisites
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
    "--device", "emulator-$Port",
    "--variant", $Variant,
    "--state", $State
)

if ($Apk) {
    $Arguments += @(
        "--apk", (Resolve-Path $Apk).Path
    )
} else {
    $Arguments += @("--package", $Package)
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
        (Test-Path $Adb) -and
        $Existing -and
        $Existing.setup_status -eq "ready" -and
        $Existing.device_serial -eq $Serial
    ) {

        Push-Location $Repo

        try {

            $Probe = @"
import sys
try:
    import frida
    from auditor.device import Device, SERVER
    from auditor.provision_frida import verify_device

    device = Device(sys.argv[1], sys.argv[2])
    verify_device(device, sys.argv[3])

    if not device.shell("pidof frida-server", check=False):
        raise RuntimeError("Frida server is not running")

    if device.shell(SERVER + " --version") != frida.__version__:
        raise RuntimeError("Frida version mismatch")

    frida.get_device(device.serial, timeout=10).enumerate_processes()

    enabled = device.shell(
        "settings --user 0 get secure enabled_notification_listeners"
    ).split(":")

    app = "com.sfgg.notificationaudit"

    if not any(x in enabled for x in (
        app + "/.AuditNotificationListener",
        app + "/" + app + ".AuditNotificationListener"
    )):
        raise RuntimeError("Notification listener permission missing")

    device.shell("run-as " + app + " id")

    print("[PASS] Existing research environment verified")

except Exception as exc:
    print("[SETUP REQUIRED]", exc)
    sys.exit(1)
"@

            $Probe | & $Python - $Serial $Adb $Name

            $EnvironmentReady = ($LASTEXITCODE -eq 0)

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
            InstallPrerequisites = [bool]$InstallPrerequisites
        }

        if ($Existing) {

            $Options["Api"] = [int]$Existing.android_api
            $Options["RamMB"] = [int]$Existing.ram_mb
            $Options["Cores"] = [int]$Existing.cpu_cores
            $Options["StorageGB"] = [int]$Existing.storage_gb
            $Options["Profile"] = $Existing.device_profile
        }

        & "$Repo\setup.ps1" @Options

        if (-not (Test-Path $Python) -or -not (Test-Path $Adb)) {
            throw "Automatic setup did not produce required tools."
        }
    }

    $Arguments += @("--adb", $Adb)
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
