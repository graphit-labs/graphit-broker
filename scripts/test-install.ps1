#Requires -Version 5.1
param([Parameter(Mandatory = $true)][string]$Archive)
$ErrorActionPreference = 'Stop'
if ([Environment]::OSVersion.Platform -ne [PlatformID]::Win32NT) { throw 'This qualification requires native Windows.' }
$repo = Split-Path -Parent $PSScriptRoot
$Archive = (Resolve-Path -LiteralPath $Archive).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('broker-installer-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
# -Archive must never contact GitHub, even when no credentials/network exist.
function Invoke-WebRequest { throw 'Local installation attempted a download.' }
function Invoke-RestMethod { throw 'Local installation attempted discovery.' }
function Assert-Package($Directory) {
    if ((Get-Content -Raw -LiteralPath (Join-Path $Directory 'graphit-runtime/build.json')) -cne 'unrelated Code build receipt') { throw 'Code receipt was changed.' }
    foreach ($item in @($manifest.executables) + @($manifest.libraries)) {
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $Directory $item.file)).Hash -ine $item.sha256) { throw 'Installed runtime digest differs.' }
    }
    if (@(Get-ChildItem -LiteralPath $Directory -Force -Recurse | Where-Object { $_.Name -like '.broker-install-*' -or $_.Name -like '*.replacing-*' }).Count) { throw 'Installer left staging or backup files.' }
}
function Assert-PublicationFailure($Failure) {
    if (-not $Failure -or -not $Failure.Exception.InnerException -or
        $Failure.Exception.Message -notlike "*Could not install 'graphit-broker.exe'*" -or
        $Failure.Exception.Message -notmatch 'Files already installed: (?<published>.+)\. Close any process') { throw 'Missing publication error, cause or applied-file report.' }
    $published = $Matches.published
    if (-not $published.Contains('graphit-runtime/broker/windows-libraries.json') -or $published.Contains('graphit-broker.exe')) { throw 'Incorrect applied-file report.' }
    $cause = $Failure.Exception
    while ($cause.InnerException) { $cause = $cause.InnerException }
    if ($cause -isnot [IO.IOException] -and $cause -isnot [UnauthorizedAccessException]) { throw "Unexpected underlying publication error: $($cause.GetType().FullName)" }
}
try {
    $destination = Join-Path $root ('install ' + [char]0x03b1)
    New-Item -ItemType Directory -Path (Join-Path $destination 'graphit-runtime') -Force | Out-Null
    $marker = Join-Path $destination 'graphit-runtime/build.json'
    Set-Content -LiteralPath $marker -Value 'unrelated Code build receipt' -NoNewline
    & (Join-Path $repo 'install.ps1') -Archive $Archive -InstallDir $destination
    if ((Get-Content -Raw -LiteralPath $marker) -cne 'unrelated Code build receipt') { throw 'Code receipt was changed.' }
    $manifest = Get-Content -Raw -LiteralPath (Join-Path $destination 'graphit-runtime/broker/windows-libraries.json') | ConvertFrom-Json
    foreach ($item in @($manifest.executables) + @($manifest.libraries)) {
        if ((Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $destination $item.file)).Hash -ine $item.sha256) { throw 'Installed runtime digest differs.' }
    }
    $relocated = Join-Path $root ('relocated ' + [char]0x03b2)
    Move-Item -LiteralPath $destination -Destination $relocated
    $originalPath = $env:PATH
    try {
        $env:PATH = "$env:SystemRoot\System32;$env:SystemRoot"
        $version = & (Join-Path $relocated 'graphit-broker.exe') --version
        if ($LASTEXITCODE -ne 0 -or $version -notmatch '^graphit-broker [0-9]+\.[0-9]+\.[0-9]+$') { throw 'Relocated package did not start.' }
    } finally { $env:PATH = $originalPath }
    & (Join-Path $repo 'install.ps1') -Archive $Archive -InstallDir $relocated
    Assert-Package $relocated
    Write-Host 'PASS: fresh installation, Unicode/spaces, relocation and replacement of existing files.'

    $blocked = Join-Path $relocated 'graphit-broker.exe'
    $attributes = [IO.File]::GetAttributes($blocked)
    try {
        [IO.File]::SetAttributes($blocked, ($attributes -bor [IO.FileAttributes]::ReadOnly))
        $failure = $null
        try { & (Join-Path $repo 'install.ps1') -Archive $Archive -InstallDir $relocated } catch { $failure = $_ }
        Assert-PublicationFailure $failure
        if (-not ([IO.File]::GetAttributes($blocked) -band [IO.FileAttributes]::ReadOnly)) { throw 'Installer cleared the readonly attribute.' }
        Assert-Package $relocated
        Write-Host 'PASS: readonly destination rejects replacement, preserving bytes, readonly bit, applied-file report and unrelated files.'
    } finally { [IO.File]::SetAttributes($blocked, $attributes) }

    $handle = [IO.File]::Open($blocked, [IO.FileMode]::Open, [IO.FileAccess]::Read, [IO.FileShare]::None)
    try {
        $firstByte = $handle.ReadByte()
        $failure = $null
        try { & (Join-Path $repo 'install.ps1') -Archive $Archive -InstallDir $relocated } catch { $failure = $_ }
        Assert-PublicationFailure $failure
        $handle.Position = 0
        if ($handle.ReadByte() -ne $firstByte) { throw 'Exclusive handle no longer reads its original content.' }
    } finally { $handle.Dispose() }
    Assert-Package $relocated
    Write-Host 'PASS: exclusive handle rejects replacement with original cause and explicit partial publication.'

    $linked = Join-Path $root ('linked prefix ' + [char]0x03b3)
    $linkCreated = $false
    try {
        New-Item -ItemType Junction -Path $linked -Target $relocated | Out-Null
        $linkCreated = $true
    } catch { Write-Host "SKIP: directory junction unavailable on this Windows host: $($_.Exception.Message)" }
    if ($linkCreated) {
        try {
            & (Join-Path $repo 'install.ps1') -Archive $Archive -InstallDir $linked
            if (-not ((Get-Item -LiteralPath $linked -Force).Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'Installer replaced the configured directory junction.' }
            Assert-Package $relocated
            Write-Host 'PASS: configured directory junction remains linked and updates its target.'
        } finally { [IO.Directory]::Delete($linked) }
    }
    $before = (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $relocated 'graphit-broker.exe')).Hash
    $damaged = Join-Path $root 'graphit-broker-windows-amd64.tar.gz'
    Copy-Item -LiteralPath $Archive -Destination $damaged
    Set-Content -LiteralPath ($damaged.Substring(0, $damaged.Length - 7) + '.sha256') -Value (('0' * 64) + '  graphit-broker-windows-amd64.tar.gz')
    $rejected = $false
    try { & (Join-Path $repo 'install.ps1') -Archive $damaged -InstallDir $relocated }
    catch { if ($_ -notmatch 'SHA-256 mismatch') { throw }; $rejected = $true }
    if (-not $rejected -or (Get-FileHash -Algorithm SHA256 -LiteralPath (Join-Path $relocated 'graphit-broker.exe')).Hash -cne $before) { throw 'Invalid package changed the installation.' }
    Assert-Package $relocated
    Write-Host "PASS: complete Windows installer qualification on PowerShell $($PSVersionTable.PSVersion)."
} finally { Remove-Item -LiteralPath $root -Recurse -Force }
