param(
    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Name = "PushPrivacy-Audit",

    [ValidateRange(5554, 5584)]
    [int]$Port = 5556,

    [ValidateRange(60, 900)]
    [int]$BootTimeoutSeconds = 300,

    [switch]$Headless,

    [string]$SdkRoot = "",

    [ValidateSet("auto", "host", "swiftshader")]
    [string]$Gpu = "auto",

    [hashtable]$DeviceLock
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
. "$PSScriptRoot\device_lock.ps1"
$OwnsLock = -not $DeviceLock
if ($OwnsLock) {
    $DeviceLock = Enter-AuditDeviceLock -Repo $Repo -Serial $Serial
} elseif (
    $DeviceLock.Path -ne (Join-Path $Repo "runs\$Serial.lock") -or
    -not $DeviceLock.Stream.CanWrite
) {
    throw "Startup device lock ownership could not be verified."
}
try {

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

function Invoke-BoundedTool {
    param(
        [string[]]$Arguments,
        [int]$TimeoutSeconds = 15,
        [switch]$AllowFailure,

        [string]$Executable = $Adb
    )

    $Process = New-Object System.Diagnostics.Process

    try {
        foreach ($Argument in $Arguments) {
            if ($Argument -match '["\\\r\n]') {
                throw "Unsupported ADB argument."
            }
        }

        $Process.StartInfo.FileName = $Executable

        $Process.StartInfo.Arguments = (
            ($Arguments | ForEach-Object {
                '"' + $_ + '"'
            }) -join " "
        )

        $Process.StartInfo.UseShellExecute = $false
        $Process.StartInfo.CreateNoWindow = $true
        $Process.StartInfo.RedirectStandardOutput = $true
        $Process.StartInfo.RedirectStandardError = $true

        $null = $Process.Start()

        $Stdout = $Process.StandardOutput.ReadToEndAsync()
        $Stderr = $Process.StandardError.ReadToEndAsync()

        if (-not $Process.WaitForExit($TimeoutSeconds * 1000)) {

            try {
                $Process.Kill()
            } catch {}

            Write-Host "[TIMEOUT] ADB $($Arguments -join ' ')"

            throw "ADB operation exceeded $TimeoutSeconds seconds."
        }

        if (-not $Stdout.Wait(2000) -or -not $Stderr.Wait(2000)) {
            throw "ADB output could not be collected."
        }

        if ($Process.ExitCode -ne 0) {
            throw "ADB failed: $($Stderr.Result.Trim())"
        }

        return ($Stdout.Result -split '[\r\n]+' |
            ForEach-Object { $_.Trim() } |
            Where-Object { $_ -ne "" })

    } catch {
        if ($AllowFailure) {
            return
        }

        throw

    } finally {
        $Process.Dispose()
    }
}

function Invoke-AdbBounded {
    param([string[]]$Arguments, [int]$TimeoutSeconds = 15)

    Invoke-BoundedTool -Arguments $Arguments -TimeoutSeconds $TimeoutSeconds
}

function Invoke-AdbProbe {
    param([string[]]$Arguments)

    Invoke-BoundedTool -Arguments $Arguments -AllowFailure
}

function Get-AvdName {
    param([string]$Device)

    $Output = @(
        Invoke-AdbProbe -Arguments @(
            "-s", $Device, "emu", "avd", "name"
        )
    )

    if ($Output.Count -eq 2 -and $Output[1] -eq "OK") {
        return $Output[0]
    }

}

Write-Host "[CONFIG] AVD: $Name"
Write-Host "[CONFIG] Serial: $Serial"
Write-Host "[CONFIG] Headless requested: $Headless"

$Process = $null
$LogPrefix = $null
Write-Host "[CHECK] Enumerating connected Android devices"

$Devices = @(
    Invoke-AdbBounded -Arguments @("devices")
)

$Running = @(
    $Devices | ForEach-Object {

        if ($_ -match '^(emulator-\d+)\s+(\S+)') {

            $DetectedSerial = $Matches[1]
            $DetectedState = $Matches[2]

            if (
                $DetectedSerial -eq $Serial -and
                $DetectedState -ne "device"
            ) {
                throw (
                    "Research emulator $Serial is $DetectedState. " +
                    "Close the frozen emulator and rerun the audit. " +
                    "No AVD data has been intentionally erased."
                )
            }

            if ($DetectedState -eq "device") {
                $DetectedSerial
            }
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

    $Acceleration = @(Invoke-BoundedTool -Executable $Emulator -Arguments @("-accel-check"))
    if (($Acceleration -join "`n") -notmatch '(?m)^accel:\s*0\s*$') {
        throw "Hardware acceleration is unavailable. Run the host-readiness check for diagnostics."
    }

    $Logs = Join-Path $Repo "tools\bootstrap\logs"

    New-Item -ItemType Directory -Force $Logs |
        Out-Null

    $LaunchArgs = @(
        "-avd", $Name,
        "-port", "$Port",
        "-gpu", $Gpu,
        "-no-snapshot-load"
    )

    if ($Gpu -eq "swiftshader") {
        $LaunchArgs[-1] = "-no-snapshot"
    }
    if ($Headless) {
        $LaunchArgs += "-no-window"
    }

    $LaunchId = [DateTime]::UtcNow.ToString("yyyyMMddTHHmmssfffZ") + "-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    $LogPrefix = Join-Path $Logs "$Name-$LaunchId"
    Write-Host "[START] Launching dedicated research emulator with GPU mode $Gpu"

    $LauncherPython = Join-Path $Repo ".venv\Scripts\python.exe"
    if (-not (Test-Path -LiteralPath $LauncherPython)) {
        throw "The repository Python environment is missing. Run setup.ps1 first."
    }
    $Launcher = Join-Path $Repo "auditor\emulator_launch.py"
    $LauncherPid = & $LauncherPython $Launcher $Emulator $LogPrefix @LaunchArgs
    if ($LASTEXITCODE -ne 0 -or "$LauncherPid" -notmatch '^\d+$') {
        throw "Managed emulator launch failed. Inspect $LogPrefix.stderr.log."
    }
    $Process = Get-Process -Id ([int]$LauncherPid) -ErrorAction SilentlyContinue
    if (-not $Process) {
        throw "Emulator exited immediately. Inspect $LogPrefix.stderr.log."
    }

    Write-Host "[INFO] Launcher PID: $($Process.Id)"
    Write-Host "[INFO] Startup logs: $LogPrefix.stdout.log and $LogPrefix.stderr.log"
}

Write-Host "[WAIT] Waiting for Android to finish booting"

$Deadline = (Get-Date).AddSeconds($BootTimeoutSeconds)
$Ready = $false
$ResponsiveSamples = 0

while ((Get-Date) -lt $Deadline) {

    if ($Process -and $Process.HasExited) {
        throw "Emulator launcher exited with code $($Process.ExitCode). Inspect $LogPrefix.stderr.log."
    }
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
                $Display = Invoke-BoundedTool -Arguments @(
                    "-s", $Serial, "shell", "wm", "size"
                ) -TimeoutSeconds 5 -AllowFailure
                $SystemUi = Invoke-BoundedTool -Arguments @(
                    "-s", $Serial, "shell", "pidof", "com.android.systemui"
                ) -TimeoutSeconds 5 -AllowFailure
                if ("$Display" -match "Physical size:" -and "$SystemUi" -match '^\d+$') {
                    $ResponsiveSamples++
                    if ($ResponsiveSamples -ge 2) {
                        $Ready = $true
                        break
                    }
                    Start-Sleep -Seconds 3
                    continue
                }
            }
        }
    }

    $ResponsiveSamples = 0
    Start-Sleep -Seconds 3
}

if (-not $Ready) {
    throw "Android did not reach stable boot and System UI readiness. Inspect the startup logs. If the emulator is black, relaunch the verified AVD with -Gpu swiftshader."
}

Write-Host "[PASS] Android boot and System UI service checks passed"
if (-not $Headless) {
    Write-Host "[INFO] Confirm the window is visible. For a black screen or graphics errors, close this AVD and relaunch with -Gpu swiftshader."
}
Write-Host "[PASS] AVD identity verified"

$Api = Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "getprop ro.build.version.sdk")
$Abi = Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "getprop ro.product.cpu.abi")

if ("$Api".Trim() -ne "$($Config.android_api)") {
    throw "Unexpected Android API."
}

if ("$Abi".Trim() -ne $Config.abi) {
    throw "Unexpected CPU architecture."
}

Write-Host "[PASS] Android API: $Api"
Write-Host "[PASS] Architecture: $Abi"

# An AVD name can be duplicated in an external AVD registry.
$ActualPath = @(Invoke-AdbBounded -Arguments @("-s", $Serial, "emu", "avd", "path"))
if (
    (Get-AvdName $Serial) -ne $Name -or
    $ActualPath.Count -ne 2 -or $ActualPath[1] -ne "OK" -or
    [IO.Path]::GetFullPath($ActualPath[0]) -ne [IO.Path]::GetFullPath($AvdPath)
) {
    throw "Selected emulator is not running from the managed AVD directory."
}

if ((Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "id", "-u")) -ne "0") {
    if ((Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "getprop", "ro.debuggable")) -ne "1") {
        throw "The managed image is not debuggable. Use a supported Google APIs image."
    }
    Invoke-AdbBounded -Arguments @("-s", $Serial, "root") -TimeoutSeconds 30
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

$Gms = Invoke-AdbBounded -Arguments @(
    "-s", $Serial, "shell", "pm path com.google.android.gms"
)

if (
    "$Gms" -notmatch "package:"
) {
    throw "Google Play services missing."
}

Write-Host "[PASS] Google Play services installed"

Write-Host "`n=== Runtime hardware ==="

Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "grep MemTotal /proc/meminfo")
Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "cat /sys/devices/system/cpu/online")
Invoke-AdbBounded -Arguments @("-s", $Serial, "shell", "df -h /data") -TimeoutSeconds 90

Write-Host "`n[PASS] Dedicated research emulator ready"
Write-Host "[DEVICE] $Serial"
Write-Host "[INFO] Existing unrelated emulators were not modified."
} finally {
    if ($OwnsLock) {
        Exit-AuditDeviceLock $DeviceLock
    }
}
