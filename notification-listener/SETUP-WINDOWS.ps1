$ErrorActionPreference = 'Stop'
# This project is designed to live alongside the existing receiver/ project.
# Reuse its Gradle wrapper files instead of downloading executable binaries.
$project = $PSScriptRoot
$repository = Split-Path $project -Parent
$source = Join-Path $repository 'receiver'
foreach ($name in @('gradlew.bat', 'gradlew')) {
    $src = Join-Path $source $name
    if (Test-Path $src) { Copy-Item $src (Join-Path $project $name) -Force }
}
$jar = Join-Path $source 'gradle\wrapper\gradle-wrapper.jar'
if (-not (Test-Path $jar)) { throw "Cannot find Gradle wrapper jar: $jar" }
Copy-Item $jar (Join-Path $project 'gradle\wrapper\gradle-wrapper.jar') -Force
Write-Host '[PASS] Gradle wrapper copied. Open notification-listener in Android Studio.'
