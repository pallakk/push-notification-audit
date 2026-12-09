param(
    [ValidateSet(30, 34)]
    [int]$Api = 34,

    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Name = "PushPrivacy-Audit",

    [ValidateRange(1536, 8192)]
    [int]$RamMB = 4096,

    [ValidateRange(2, 8)]
    [int]$Cores = 4,

    [ValidateRange(4, 64)]
    [int]$StorageGB = 8,

    [string]$Profile = "pixel_5",

    [ValidateRange(5554, 5584)]
    [int]$Port = 5556,

    [ValidateRange(60, 900)]
    [int]$BootTimeoutSeconds = 300,

    [switch]$Headless,

    [string]$SdkRoot = "",

    [string]$PythonExe = "",

    [switch]$InstallPrerequisites,

    [string]$PreflightApk = "",

    [ValidateSet("auto", "host", "swiftshader")]
    [string]$Gpu = "auto",

    [switch]$Synthetic,

    [switch]$HostOnly
)

$ErrorActionPreference = "Stop"

$Repo = $PSScriptRoot

if (-not $HostOnly -and $Port % 2 -ne 0) {
    throw "Emulator port must be even."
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

$SdkRoot = [System.IO.Path]::GetFullPath($SdkRoot)

$env:ANDROID_HOME = $SdkRoot
$env:ANDROID_SDK_ROOT = $SdkRoot

$Serial = "emulator-$Port"
. "$Repo\scripts\device_lock.ps1"
$DeviceLock = $null
if (-not $HostOnly) {
    $DeviceLock = Enter-AuditDeviceLock -Repo $Repo -Serial $Serial
}

Push-Location $Repo

try {

    Write-Host "`n===================================="
    Write-Host " Push Notification Privacy Auditor"
    Write-Host " Automated Environment Setup"
    Write-Host "===================================="

    if ($HostOnly) {
        Write-Host "`n[CONFIG] Host preparation only"
    } else {
        Write-Host "`n[CONFIG] Emulator: $Name"
        Write-Host "[CONFIG] Android API: $Api"
        Write-Host "[CONFIG] RAM: $RamMB MB"
        Write-Host "[CONFIG] CPU cores: $Cores"
        Write-Host "[CONFIG] Storage: $StorageGB GB"
        Write-Host "[CONFIG] Device profile: $Profile"
        Write-Host "[CONFIG] Serial: $Serial"
    }

    Write-Host "`n=== 1/6: Host dependencies ==="

    & "$Repo\scripts\bootstrap_prerequisites.ps1" `
        -PythonExe $PythonExe `
        -InstallPrerequisites:$InstallPrerequisites

    $PythonExe = $env:AUDIT_BOOTSTRAP_PYTHON

    $HostOptions = @{}

    if ($PythonExe) {
        $HostOptions["PythonExe"] = $PythonExe
    }

    & "$Repo\scripts\bootstrap_host.ps1" -Resume @HostOptions

    $VenvPython = Join-Path $Repo ".venv\Scripts\python.exe"

    if (-not (Test-Path $VenvPython)) {
        throw "Repository Python environment missing."
    }

    if ($PreflightApk -and -not $HostOnly) {
        $PreflightArgs = @("-m", "auditor.apk_preflight", $PreflightApk, "--api", "$Api")
        if ($Synthetic) {
            $PreflightArgs += "--synthetic"
        }
        & $VenvPython @PreflightArgs
        if ($LASTEXITCODE -ne 0) {
            throw "APK preflight failed. Review the diagnostic above."
        }
    }

    Write-Host "`n=== 2/6: Android SDK ==="

    & "$Repo\scripts\bootstrap_sdk.ps1" `
        -Api $Api `
        -SdkRoot $SdkRoot -ToolsOnly:$HostOnly

    if ($HostOnly) {
        Write-Host "[PASS] HOST READY. Provide an APK to audit.ps1 to select or prepare a managed emulator."
        return
    }

    Write-Host "`n=== 3/6: Emulator provisioning ==="

    & "$Repo\scripts\provision_avd.ps1" `
        -Api $Api `
        -Name $Name `
        -RamMB $RamMB `
        -Cores $Cores `
        -StorageGB $StorageGB `
        -Profile $Profile `
        -SdkRoot $SdkRoot

    Write-Host "`n=== 4/6: Emulator startup ==="

    & "$Repo\scripts\start_avd.ps1" `
        -Name $Name `
        -Port $Port `
        -BootTimeoutSeconds $BootTimeoutSeconds `
        -Headless:$Headless `
        -Gpu $Gpu `
        -DeviceLock $DeviceLock `
        -SdkRoot $SdkRoot

    $Adb = Join-Path $SdkRoot "platform-tools\adb.exe"
    & $VenvPython -m auditor.device_readiness --device $Serial --name $Name --adb $Adb
    $CollectorsReady = $LASTEXITCODE -eq 0

    Write-Host "`n=== 5/6: Frida provisioning ==="

    if ($CollectorsReady) {
        Write-Host "[REUSE] Verified Frida connectivity"
    } else {
        & $VenvPython -m auditor.provision_frida `
            --device $Serial `
            --name $Name `
            --adb $Adb

        if ($LASTEXITCODE -ne 0) {
            throw "Frida provisioning failed."
        }
        & $VenvPython -m auditor.device_readiness --device $Serial --name $Name --adb $Adb
        $CollectorsReady = $LASTEXITCODE -eq 0
    }

    Write-Host "`n=== 6/6: Notification listener ==="

    if ($CollectorsReady) {
        Write-Host "[REUSE] Verified notification listener access"
    } else {
        & "$Repo\scripts\provision_listener.ps1" `
            -Name $Name `
            -Port $Port `
            -SdkRoot $SdkRoot `
            -PythonExe $VenvPython
    }

    Write-Host "`n=== Save environment manifest ==="

    $ManifestRoot = Join-Path $Repo "tools\bootstrap"

    New-Item -ItemType Directory -Force `
        $ManifestRoot | Out-Null

    $Manifest = [ordered]@{
        schema_version = 1
        setup_status = "ready"
        validated_at_utc = [DateTime]::UtcNow.ToString("o")
        avd_name = $Name
        device_serial = $Serial
        android_api = $Api
        abi = "x86_64"
        system_image = "system-images;android-$Api;google_apis;x86_64"
        ram_mb = $RamMB
        cpu_cores = $Cores
        storage_gb = $StorageGB
        device_profile = $Profile
        headless_requested = [bool]$Headless
        android_sdk_root = $SdkRoot
        python_executable = $VenvPython
        python_version = "$(& $VenvPython --version)"
        node_version = "$(node --version)"
        frida_version = "$(& $VenvPython -c 'import frida; print(frida.__version__)')"
        android_build_fingerprint = "$(& $Adb -s $Serial shell getprop ro.build.fingerprint)"
        notification_capture_verified = $true
    }

    $ManifestPath = Join-Path `
        $ManifestRoot "$Name.environment.json"

    $Manifest | ConvertTo-Json -Depth 5 |
        Set-Content $ManifestPath -Encoding utf8

    Write-Host "`n===================================="
    Write-Host "[PASS] ENVIRONMENT READY"
    Write-Host "===================================="

    Write-Host "Emulator: $Name"
    Write-Host "Device: $Serial"
    Write-Host "Python: $VenvPython"
    Write-Host "ADB: $Adb"
    Write-Host "Manifest: $ManifestPath"

} finally {
    Pop-Location
    if ($DeviceLock) {
        Exit-AuditDeviceLock $DeviceLock
    }
}
