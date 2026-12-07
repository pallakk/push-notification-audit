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

    [switch]$Ready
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

if (-not (Test-Path $Python)) {
    throw "Run setup.ps1 first."
}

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

    if (-not (Test-Path $Adb)) {
        throw "ADB not found. Run setup.ps1 or specify -SdkRoot."
    }

    $Arguments += @("--adb", $Adb)
}

Push-Location $Repo

try {

    & $Python @Arguments

    $Status = $LASTEXITCODE

} finally {
    Pop-Location
}

exit $Status
