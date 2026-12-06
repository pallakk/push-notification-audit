param(
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Name = "PushPrivacy-Audit",

    [ValidateRange(5554, 5584)]
    [int]$Port = 5556,

    [ValidateRange(60, 900)]
    [int]$BootTimeoutSeconds = 300,

    [switch]$Headless,

    [string]$SdkRoot = ""
)

$ErrorActionPreference = "Stop"

$Repo = Split-Path $PSScriptRoot -Parent

if ($Port % 2 -ne 0) {
    throw "The emulator console port must be even."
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

$Adb = Join-Path $SdkRoot "platform-tools\adb.exe"
$Emulator = Join-Path $SdkRoot "emulator\emulator.exe"

$Serial = "emulator-$Port"

$AvdPath = Join-Path $Repo "tools\avds\$Name.avd"
$ManifestPath = Join-Path $AvdPath "audit-environment.json"

foreach ($Required in @($Adb, $Emulator, $ManifestPath)) {
    if (-not (Test-Path $Required)) {
        throw "Missing prerequisite: $Required"
    }
}

$Config = Get-Content $ManifestPath -Raw |
    ConvertFrom-Json

if ($Config.avd_name -ne $Name) {
    throw "AVD manifest identity mismatch."
}

function Invoke-AdbProbe {
    param([string[]]$Arguments)

    try {
        $Output = @(& $Adb @Arguments 2>$null)

        if ($LASTEXITCODE -eq 0) {
            return $Output
        }
    } catch {
        return
    }
}

function Get-AvdName {
    param([string]$Device)

    $Output = @(
        Invoke-AdbProbe -Arguments @(
            "-s", $Device, "emu", "avd", "name"
        )
    )

    return (
        $Output |
        Where-Object {
            $_ -and $_ -ne "OK"
        } |
        Select-Object -First 1
    )
}

Write-Host "[CONFIG] AVD: $Name"
Write-Host "[CONFIG] Serial: $Serial"
Write-Host "[CONFIG] Headless requested: $Headless"

$Devices = @(& $Adb devices)

if ($LASTEXITCODE -ne 0) {
    throw "Could not enumerate ADB devices."
}

$Running = @(
    $Devices | ForEach-Object {
        if ($_ -match '^(emulator-\d+)\s+\S+') {
            $Matches[1]
        }
    }
)

foreach ($Device in $Running) {

    $ExistingName = Get-AvdName $Device

    if ($ExistingName -eq $Name -and $Device -ne $Serial) {
        throw "Requested AVD is already running at $Device. Select its port."
    }
}

if ($Running -contains $Serial) {

    if ((Get-AvdName $Serial) -ne $Name) {
        throw "Requested port belongs to another or unidentified emulator."
    }

    Write-Host "[REUSE] Existing running audit emulator"

} else {

    $Ports = @($Port, ($Port + 1))

    $Occupied = @(
        Get-NetTCPConnection `
            -LocalPort $Ports `
            -State Listen `
            -ErrorAction SilentlyContinue
    )

    if ($Occupied.Count -gt 0) {
        throw "Requested emulator ports are occupied."
    }

    $Logs = Join-Path $Repo "tools\bootstrap\logs"

    New-Item -ItemType Directory -Force $Logs |
        Out-Null

    $LaunchArgs = @(
        "-avd", $Name,
        "-port", "$Port",
        "-no-snapshot-load"
    )

    if ($Headless) {
        $LaunchArgs += "-no-window"
    }

    Write-Host "[START] Launching dedicated research emulator"

    $Process = Start-Process `
        -FilePath $Emulator `
        -ArgumentList $LaunchArgs `
        -RedirectStandardOutput "$Logs\$Name.stdout.log" `
        -RedirectStandardError "$Logs\$Name.stderr.log" `
        -PassThru

    Write-Host "[INFO] Launcher PID: $($Process.Id)"
    Write-Host "[INFO] Startup logs: $Logs"
}

Write-Host "[WAIT] Waiting for Android to finish booting"

$Deadline = (Get-Date).AddSeconds($BootTimeoutSeconds)
$Ready = $false

while ((Get-Date) -lt $Deadline) {

    $State = Invoke-AdbProbe -Arguments @(
        "-s", $Serial, "get-state"
    )

    if ($State -eq "device") {

        $ActualName = Get-AvdName $Serial

        if ($ActualName -and $ActualName -ne $Name) {
            throw "Unexpected emulator identity. Aborting."
        }

        if ($ActualName -eq $Name) {

            $Boot = Invoke-AdbProbe -Arguments @(
                "-s", $Serial, "shell",
                "getprop sys.boot_completed"
            )

            if ($Boot -eq "1") {
                $Ready = $true
                break
            }
        }
    }

    Start-Sleep -Seconds 3
}

if (-not $Ready) {
    throw "Emulator boot timed out. Inspect startup logs."
}

Write-Host "[PASS] Android boot completed"
Write-Host "[PASS] AVD identity verified"

$Api = & $Adb -s $Serial shell getprop ro.build.version.sdk
$Abi = & $Adb -s $Serial shell getprop ro.product.cpu.abi

if ("$Api".Trim() -ne "$($Config.android_api)") {
    throw "Unexpected Android API."
}

if ("$Abi".Trim() -ne $Config.abi) {
    throw "Unexpected CPU architecture."
}

Write-Host "[PASS] Android API: $Api"
Write-Host "[PASS] Architecture: $Abi"

# Root only the verified research emulator.

if ((Get-AvdName $Serial) -ne $Name) {
    throw "AVD identity changed."
}

& $Adb -s $Serial root

if ($LASTEXITCODE -ne 0) {
    throw "ADB root request failed."
}

$Deadline = (Get-Date).AddSeconds(45)
$RootReady = $false

while ((Get-Date) -lt $Deadline) {

    if ((Get-AvdName $Serial) -eq $Name) {

        $Uid = Invoke-AdbProbe -Arguments @(
            "-s", $Serial, "shell", "id -u"
        )

        if ($Uid -eq "0") {
            $RootReady = $true
            break
        }
    }

    Start-Sleep -Seconds 2
}

if (-not $RootReady) {
    throw "Root access could not be verified."
}

Write-Host "[PASS] Root access verified"

$Gms = & $Adb -s $Serial shell pm path com.google.android.gms

if (
    $LASTEXITCODE -ne 0 -or
    "$Gms" -notmatch "package:"
) {
    throw "Google Play services missing."
}

Write-Host "[PASS] Google Play services installed"

Write-Host "`n=== Runtime hardware ==="

& $Adb -s $Serial shell "grep MemTotal /proc/meminfo"
& $Adb -s $Serial shell "cat /sys/devices/system/cpu/online"
& $Adb -s $Serial shell "df -h /data"

Write-Host "`n[PASS] Dedicated research emulator ready"
Write-Host "[DEVICE] $Serial"
Write-Host "[INFO] Existing unrelated emulators were not modified."
