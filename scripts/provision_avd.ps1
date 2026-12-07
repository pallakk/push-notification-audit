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

    [ValidatePattern('^[A-Za-z0-9_-]+$')]
    [string]$Profile = "pixel_5",

    [string]$SdkRoot = ""
)

$ErrorActionPreference = "Stop"

$Repo = Split-Path $PSScriptRoot -Parent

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

$AvdManager = Join-Path $SdkRoot `
    "cmdline-tools\latest\bin\avdmanager.bat"

$Emulator = Join-Path $SdkRoot `
    "emulator\emulator.exe"

$Image = "system-images;android-$Api;google_apis;x86_64"

$ImagePath = Join-Path $SdkRoot `
    "system-images\android-$Api\google_apis\x86_64\system.img"

foreach ($Required in @($AvdManager, $Emulator, $ImagePath)) {
    if (-not (Test-Path $Required)) {
        throw "Missing dependency: $Required. Run bootstrap_sdk.ps1 first."
    }
}

# Keep newly provisioned emulator data in the ignored tools directory.

$AvdRoot = Join-Path $Repo "tools\avds"

New-Item -ItemType Directory -Force $AvdRoot | Out-Null

$AvdPath = Join-Path $AvdRoot "$Name.avd"

$ConfigPath = Join-Path $AvdPath "config.ini"
$ManifestPath = Join-Path $AvdPath "audit-environment.json"

$Configuration = [ordered]@{
    schema_version = 1
    avd_name = $Name
    android_api = $Api
    system_image = $Image
    abi = "x86_64"
    device_profile = $Profile
    ram_mb = $RamMB
    cpu_cores = $Cores
    storage_gb = $StorageGB
}

$Existing = @(& $Emulator -list-avds)

if ($LASTEXITCODE -ne 0) {
    throw "Could not list existing virtual devices."
}

if ($Existing -contains $Name) {

    # Never overwrite an unrelated emulator.

    if (
        -not (Test-Path $ManifestPath) -or
        -not (Test-Path $ConfigPath)
    ) {
        throw "AVD name already in use. Choose a different -Name."
    }

    $Previous = Get-Content $ManifestPath -Raw |
        ConvertFrom-Json

    foreach ($Key in $Configuration.Keys) {
        if ($Previous.$Key -ne $Configuration[$Key]) {
            throw "Existing AVD configuration differs at $Key. Choose a new -Name."
        }
    }

    Write-Host "[REUSE] Previously provisioned AVD: $Name"

} else {

    if (Test-Path $AvdPath) {
        throw "Existing AVD directory without registration. Inspect it manually."
    }

    Write-Host "[CREATE] $Name"
    Write-Host "[IMAGE] $Image"
    Write-Host "[PROFILE] $Profile"

    "no" | & $AvdManager create avd `
        -n $Name `
        -k $Image `
        -d $Profile `
        -p $AvdPath

    if ($LASTEXITCODE -ne 0) {
        throw "AVD creation failed."
    }

    if (-not (Test-Path $ConfigPath)) {
        throw "AVD configuration was not created."
    }

    # Configure only the newly created audit-owned emulator.

    $Settings = [ordered]@{
        "hw.ramSize" = "$RamMB"
        "hw.cpu.ncore" = "$Cores"
        "disk.dataPartition.size" = "${StorageGB}G"
    }

    $Lines = @(Get-Content $ConfigPath)

    foreach ($Key in $Settings.Keys) {

        $Pattern = "^\s*" + [regex]::Escape($Key) + "\s*="

        $Lines = @(
            $Lines | Where-Object {
                $_ -notmatch $Pattern
            }
        )

        $Lines += "$Key=$($Settings[$Key])"
    }

    $Utf8 = New-Object System.Text.UTF8Encoding($false)

    [System.IO.File]::WriteAllLines(
        $ConfigPath,
        [string[]]$Lines,
        $Utf8
    )

    [System.IO.File]::WriteAllText(
        $ManifestPath,
        ($Configuration | ConvertTo-Json -Depth 5),
        $Utf8
    )
}

# Verify that the requested hardware configuration is present.

$Actual = @{}

Get-Content $ConfigPath | ForEach-Object {
    if ($_ -match '^([^=]+)=(.*)$') {
        $Actual[$Matches[1].Trim()] = $Matches[2].Trim()
    }
}

$Expected = @{
    "hw.ramSize" = "$RamMB"
    "hw.cpu.ncore" = "$Cores"
    "disk.dataPartition.size" = "${StorageGB}G"
}

foreach ($Key in $Expected.Keys) {
    if ($Actual[$Key] -ne $Expected[$Key]) {
        throw "AVD configuration mismatch: $Key"
    }
}

$Registered = @(& $Emulator -list-avds)

if (
    $LASTEXITCODE -ne 0 -or
    $Registered -notcontains $Name
) {
    throw "New AVD is not registered."
}

Write-Host "`n=== Resolved emulator configuration ==="

Get-Content $ManifestPath

Write-Host "`n[PASS] Emulator provisioned: $Name"
Write-Host "[PASS] Requested hardware configuration verified"
Write-Host "[INFO] Existing emulators were not overwritten."
Write-Host "[INFO] Emulator has not been started yet."
