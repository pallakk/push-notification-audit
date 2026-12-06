param(
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Name = "PushPrivacy-Audit",

    [ValidateRange(5554, 5584)]
    [int]$Port = 5556,

    [string]$SdkRoot = "",

    [string]$PythonExe = ""
)

$ErrorActionPreference = "Stop"

$Repo = Split-Path $PSScriptRoot -Parent

if ($Port % 2 -ne 0) {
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

if (-not $PythonExe) {
    $PythonExe = Join-Path $Repo ".venv\Scripts\python.exe"
}

$Adb = Join-Path $SdkRoot "platform-tools\adb.exe"

$Serial = "emulator-$Port"

$Project = Join-Path $Repo "notification-listener"

$Wrapper = Join-Path $Repo "receiver\gradlew.bat"

$Apk = Join-Path $Project `
    "app\build\outputs\apk\debug\app-debug.apk"

$App = "com.sfgg.notificationaudit"
$Component = "$App/$App.AuditNotificationListener"

foreach ($Required in @($Adb, $PythonExe, $Wrapper)) {
    if (-not (Test-Path $Required)) {
        throw "Missing prerequisite: $Required"
    }
}

Push-Location $Repo

try {

    function Confirm-DeviceIdentity {

        & $PythonExe -c `
            'from auditor.provision_frida import verify_device; from auditor.device import Device; import sys; verify_device(Device(sys.argv[1], sys.argv[3]), sys.argv[2])' `
            $Serial $Name $Adb

        if ($LASTEXITCODE -ne 0) {
            throw "Research emulator identity validation failed."
        }
    }

    Confirm-DeviceIdentity

    Write-Host "[PASS] Research emulator identity verified"

    # Reuse the tracked Gradle wrapper if versions agree.

    $ReceiverDistribution = Get-Content `
        "$Repo\receiver\gradle\wrapper\gradle-wrapper.properties" |
        Where-Object { $_ -like "distributionUrl=*" }

    $ListenerDistribution = Get-Content `
        "$Project\gradle\wrapper\gradle-wrapper.properties" |
        Where-Object { $_ -like "distributionUrl=*" }

    if ($ReceiverDistribution -ne $ListenerDistribution) {
        throw "Gradle wrapper versions differ."
    }

    Write-Host "[BUILD] Notification listener APK"

    & $Wrapper `
        --project-dir $Project `
        --no-daemon `
        --console=plain `
        :app:assembleDebug

    if ($LASTEXITCODE -ne 0) {
        throw "Notification listener build failed."
    }

    if (-not (Test-Path $Apk)) {
        throw "Listener APK missing after build."
    }

    Write-Host "[PASS] Listener APK built"

    Confirm-DeviceIdentity

    Write-Host "[INSTALL] Notification listener on $Serial"

    & $Adb -s $Serial install -r $Apk

    if ($LASTEXITCODE -ne 0) {
        throw "Notification listener installation failed."
    }

    $Installed = & $Adb -s $Serial shell pm path $App

    if ("$Installed" -notmatch "^package:") {
        throw "Listener package installation not verified."
    }

    Write-Host "[PASS] Listener installed"

    # Grant access only on the verified research emulator.

    Confirm-DeviceIdentity

    Write-Host "[CONFIGURE] Notification access"

    & $Adb -s $Serial shell `
        cmd notification allow_listener $Component 0

    if ($LASTEXITCODE -ne 0) {
        throw "Notification access grant failed."
    }

    $Deadline = (Get-Date).AddSeconds(30)
    $Granted = $false

    while ((Get-Date) -lt $Deadline) {

        $Enabled = & $Adb -s $Serial shell `
            settings --user 0 get secure enabled_notification_listeners

        if ($LASTEXITCODE -eq 0) {

            $Entries = "$Enabled".Trim() -split ":"

            if (
                $Entries -contains $Component -or
                $Entries -contains "$App/.AuditNotificationListener"
            ) {
                $Granted = $true
                break
            }
        }

        Start-Sleep -Seconds 2
    }

    if (-not $Granted) {
        throw "Notification access not verified within 30 seconds."
    }

    Write-Host "[PASS] Notification access granted"

    & $Adb -s $Serial shell run-as $App id

    if ($LASTEXITCODE -ne 0) {
        throw "Listener evidence storage inaccessible."
    }

    Write-Host "[PASS] Private evidence storage accessible"

    Start-Sleep -Seconds 3

    Confirm-DeviceIdentity

    Write-Host "`n=== Notification capture smoke test ==="

    & $PythonExe -m auditor.listener `
        --device $Serial `
        --adb $Adb

    if ($LASTEXITCODE -ne 0) {
        throw "Notification capture smoke test failed."
    }

    Write-Host "`n[PASS] Notification listener provisioning complete"

} finally {
    Pop-Location
}
