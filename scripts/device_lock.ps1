function Enter-AuditDeviceLock {
    param([string]$Repo, [string]$Serial)

    $Directory = Join-Path $Repo "runs"
    [IO.Directory]::CreateDirectory($Directory) | Out-Null
    $Path = Join-Path $Directory "$Serial.lock"
    try {
        $Stream = [IO.File]::Open($Path, "CreateNew", "Write", "Read")
    } catch [IO.IOException] {
        throw "Could not reserve $Serial for setup. Check for another audit and inspect $Path."
    }
    return @{ Path = $Path; Stream = $Stream }
}

function Exit-AuditDeviceLock {
    param([hashtable]$Lock)

    $Lock.Stream.Dispose()
    Remove-Item -LiteralPath $Lock.Path
}
