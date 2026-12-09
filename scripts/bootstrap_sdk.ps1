param(
    [ValidateSet(30, 34)]
    [int]$Api = 34,

    [string]$SdkRoot = "",
    [switch]$ToolsOnly
)

$ErrorActionPreference = "Stop"

$Repo = Split-Path $PSScriptRoot -Parent

if ($env:PROCESSOR_ARCHITECTURE -ne "AMD64") {
    throw "Currently supported host architecture: Windows AMD64."
}

# Resolve the SDK directory without requiring Android Studio.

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

New-Item -ItemType Directory -Force $SdkRoot | Out-Null

$env:ANDROID_HOME = $SdkRoot
$env:ANDROID_SDK_ROOT = $SdkRoot

Write-Host "[CONFIG] SDK: $SdkRoot"
if (-not $ToolsOnly) {
    Write-Host "[CONFIG] Android API: $Api"
    Write-Host "[CONFIG] Image: google_apis/x86_64"
}

# Locate Java.

if (
    $env:JAVA_HOME -and
    (Test-Path "$env:JAVA_HOME\bin\java.exe")
) {
    $Java = "$env:JAVA_HOME\bin\java.exe"
} else {
    $JavaCommand = Get-Command java.exe -ErrorAction SilentlyContinue

    if (-not $JavaCommand) {
        throw "Install JDK 17 and configure JAVA_HOME."
    }

    $Java = $JavaCommand.Source
    $env:JAVA_HOME = Split-Path (Split-Path $Java -Parent) -Parent
}

& $Java -version

if ($LASTEXITCODE -ne 0) {
    throw "Java validation failed."
}

# Install Android command-line tools if missing.

$ToolsRoot = Join-Path $SdkRoot "cmdline-tools"
$Latest = Join-Path $ToolsRoot "latest"

$SdkManager = Join-Path $Latest "bin\sdkmanager.bat"
$AvdManager = Join-Path $Latest "bin\avdmanager.bat"

if (
    -not (Test-Path $SdkManager) -or
    -not (Test-Path $AvdManager)
) {
    Write-Host "[INSTALL] Android command-line tools"

    $Version = "15859902"

    $ExpectedHash = "90ae805d20434428bffcb699c290860f19bb5f66a67e6b330067e3de801fb04a"

    $Url = "https://dl.google.com/android/repository/commandlinetools-win-${Version}_latest.zip"

    $Cache = Join-Path $Repo "tools\bootstrap"

    New-Item -ItemType Directory -Force $Cache | Out-Null

    $Zip = Join-Path $Cache "commandlinetools-win-$Version.zip"

    if (Test-Path $Zip) {
        $Hash = (Get-FileHash $Zip -Algorithm SHA256).Hash

        if ($Hash -ne $ExpectedHash) {
            Remove-Item $Zip
        }
    }

    if (-not (Test-Path $Zip)) {
        Invoke-WebRequest -Uri $Url -OutFile $Zip -UseBasicParsing
    }

    $Hash = (Get-FileHash $Zip -Algorithm SHA256).Hash

    if ($Hash -ne $ExpectedHash) {
        throw "Android SDK archive checksum mismatch."
    }

    Write-Host "[PASS] Download checksum verified"

    New-Item -ItemType Directory -Force $ToolsRoot | Out-Null

    $Temp = Join-Path $ToolsRoot (
        ".extract-" + [guid]::NewGuid().ToString("N").Substring(0, 8)
    )

    New-Item -ItemType Directory $Temp | Out-Null

    try {
        Write-Host "[EXTRACT] Android command-line tools"

        $Tar = Get-Command tar.exe -ErrorAction Stop

        & $Tar.Source -xf $Zip -C $Temp

        if ($LASTEXITCODE -ne 0) {
            throw "SDK archive extraction failed."
        }

        $Source = Join-Path $Temp "cmdline-tools"

        if (-not (Test-Path "$Source\bin\sdkmanager.bat")) {
            throw "Unexpected SDK archive structure."
        }

        if (-not (Test-Path "$Source\bin\avdmanager.bat")) {
            throw "AVD manager missing from archive."
        }

        New-Item -ItemType Directory -Force $ToolsRoot | Out-Null

        if (Test-Path $Latest) {
            throw "Incomplete existing command-line tools directory. Resolve it manually."
        }

        Move-Item $Source $Latest

    } finally {
        if (Test-Path $Temp) {
            Remove-Item $Temp -Recurse -Force
        }
    }
} else {
    Write-Host "[REUSE] Android command-line tools"
}

& $SdkManager "--sdk_root=$SdkRoot" --version

if ($LASTEXITCODE -ne 0) {
    throw "SDK manager validation failed."
}

# Determine which SDK components are actually missing.

$Image = "system-images;android-$Api;google_apis;x86_64"

$Packages = [ordered]@{
    "platform-tools" = "platform-tools\adb.exe"
    "emulator" = "emulator\emulator.exe"
    "platforms;android-35" = "platforms\android-35\android.jar"
    "build-tools;34.0.0" = "build-tools\34.0.0\aapt2.exe"
}

if (-not $ToolsOnly) {
    $Packages[$Image] = "system-images\android-$Api\google_apis\x86_64\system.img"
}

$Missing = @()

foreach ($Package in $Packages.Keys) {

    $Component = Join-Path $SdkRoot $Packages[$Package]

    if (Test-Path $Component) {
        Write-Host "[REUSE] $Package"
    } else {
        Write-Host "[MISSING] $Package"
        $Missing += $Package
    }
}

if ($Missing.Count -gt 0) {

    Write-Host "[ACTION] Review and accept applicable Android SDK licenses."

    & $SdkManager "--sdk_root=$SdkRoot" --licenses

    if ($LASTEXITCODE -ne 0) {
        throw "SDK license step failed."
    }

    & $SdkManager "--sdk_root=$SdkRoot" --install @Missing

    if ($LASTEXITCODE -ne 0) {
        throw "SDK package installation failed."
    }
}

foreach ($Package in $Packages.Keys) {

    if (-not (Test-Path (Join-Path $SdkRoot $Packages[$Package]))) {
        throw "SDK component missing after setup: $Package"
    }
}

if ($ToolsOnly) {
    Write-Host "[PASS] Android SDK tooling ready"
    return
}

Write-Host "`n=== Hardware acceleration ==="

& "$SdkRoot\emulator\emulator.exe" -accel-check

if ($LASTEXITCODE -ne 0) {
    throw "Hardware acceleration unavailable."
}

Write-Host "`n[PASS] Android SDK bootstrap complete."
Write-Host "[INFO] System image: $Image"
Write-Host "[INFO] Existing virtual devices remain unchanged."
