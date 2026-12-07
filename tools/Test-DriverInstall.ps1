#Requires -Version 5.1
<#
.SYNOPSIS
    Finds out whether a piece of software installs kernel drivers. Read-only.

.DESCRIPTION
    Two ways to use it:

    Before installing, inspect a downloaded file or folder:
        .\Test-DriverInstall.ps1 -Scan .\Downloads\some-tool.zip
    Lists .sys files and .inf files that install a kernel service, with their
    Authenticode signer. ZIP archives are opened (nested ones too, with size and
    path checks); other installers are not opened, because that would mean
    running them.

    Around an installation, the reliable method (run as administrator):
        .\Test-DriverInstall.ps1 -Snapshot
        ... install the software ...
        .\Test-DriverInstall.ps1 -Compare
    Reports new kernel drivers, drivers whose image path changed, drivers whose
    file was replaced in place (SHA-256), new third-party driver packages and
    any change of memory integrity (HVCI).

    Nothing in Windows is modified. The snapshot is stored under
    %ProgramData%\WindowsHardening\DriverAudit, readable and writable by
    Administrators only, so a non-elevated process cannot edit the baseline to
    hide a driver.

.PARAMETER ReportPath
    Optional text file that receives a copy of the report.
#>
[Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSReviewUnusedParameter', '', Justification = 'The switches only select a parameter set, read through ParameterSetName.')]
[CmdletBinding(DefaultParameterSetName = 'Help')]
param(
    [Parameter(ParameterSetName = 'Scan', Mandatory)][string]$Scan,
    [Parameter(ParameterSetName = 'Snapshot', Mandatory)][switch]$Snapshot,
    [Parameter(ParameterSetName = 'Compare', Mandatory)][switch]$Compare,
    [Parameter(ParameterSetName = 'Scan')]
    [Parameter(ParameterSetName = 'Compare')]
    [string]$ReportPath
)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1') -Force
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem

$stateDir = Get-ProtectedStateDirectory -Name 'DriverAudit'
$snapshotFile = Join-Path $stateDir 'snapshot.json'
$report = New-Object System.Collections.Generic.List[string]
$MaxArchiveBytes = 2GB
$MaxArchiveDepth = 3

function Write-Report([string]$Text, [string]$Color = 'Gray') {
    Write-Host $Text -ForegroundColor $Color
    $report.Add($Text)
}

function Test-Administrator {
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    return $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Get-SignatureInfo([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) {
        return [pscustomobject]@{ Status = 'file not found'; Signer = '?' }
    }
    try {
        $sig = Get-AuthenticodeSignature -LiteralPath $Path
    } catch {
        return [pscustomobject]@{ Status = "unreadable: $($_.Exception.Message)"; Signer = '?' }
    }
    $signer = if ($sig.SignerCertificate) { ($sig.SignerCertificate.Subject -split ',')[0] -replace '^CN=', '' } else { '?' }
    $status = switch ($sig.Status) {
        'Valid' { 'signed (valid)' }
        'NotSigned' { 'NOT SIGNED' }
        'HashMismatch' { 'BROKEN SIGNATURE (file modified)' }
        default { [string]$sig.Status }
    }
    [pscustomobject]@{ Status = $status; Signer = $signer }
}

function Write-Driver([string]$Name, [string]$Path, [string]$Extra = '') {
    $s = Get-SignatureInfo $Path
    $color = if ($s.Status -eq 'signed (valid)') { 'Yellow' } else { 'Red' }
    Write-Report ("  - {0}{1}" -f $Name, $Extra) $color
    Write-Report ("      file   : {0}" -f $Path)
    Write-Report ("      signer : {0}   |   signature : {1}" -f $s.Signer, $s.Status)
}

function Get-FileSha256([string]$Path) {
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $null }
    try { return (Get-FileHash -LiteralPath $Path -Algorithm SHA256).Hash } catch { return $null }
}

function Get-HvciRunning {
    $dg = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
    return [bool]($dg -and (@($dg.SecurityServicesRunning) -contains 2))
}

function Get-DriverState {
    $drivers = foreach ($d in Get-CimInstance -ClassName Win32_SystemDriver) {
        $path = Resolve-DriverPath $d.PathName
        [pscustomobject]@{
            Name = $d.Name; DisplayName = $d.DisplayName; Path = $path
            State = $d.State; StartMode = $d.StartMode; Sha256 = (Get-FileSha256 $path)
        }
    }
    $pnp = & pnputil.exe /enum-drivers
    if ($LASTEXITCODE -ne 0) { throw "pnputil /enum-drivers failed with exit code $LASTEXITCODE" }
    [pscustomobject]@{
        Date     = (Get-Date).ToString('o')
        Drivers  = @($drivers)
        Packages = @(ConvertFrom-PnpUtilOutput -Lines $pnp)
        Hvci     = (Get-HvciRunning)
    }
}

function Expand-ZipChecked([string]$Archive, [string]$Destination, [int]$Depth) {
    # Expands a ZIP only after checking its total size and that no entry
    # escapes the destination folder; then expands nested ZIPs up to a depth.
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Archive)
    try {
        $total = ($zip.Entries | Measure-Object -Property Length -Sum).Sum
        if ($total -gt $MaxArchiveBytes) { throw "Archive expands to $total bytes, over the $MaxArchiveBytes byte limit: not extracted." }
        $root = [System.IO.Path]::GetFullPath($Destination).TrimEnd('\') + '\'
        foreach ($entry in $zip.Entries) {
            $target = [System.IO.Path]::GetFullPath((Join-Path $Destination $entry.FullName))
            if (-not $target.StartsWith($root, [StringComparison]::OrdinalIgnoreCase)) { throw "Entry '$($entry.FullName)' points outside the extraction folder: not extracted." }
            if ($entry.FullName.EndsWith('/')) { New-Item -ItemType Directory -Force -Path $target | Out-Null; continue }
            New-Item -ItemType Directory -Force -Path (Split-Path $target) | Out-Null
            [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $target, $true)
        }
    } finally { $zip.Dispose() }
    if ($Depth -ge $MaxArchiveDepth) { return }
    foreach ($inner in Get-ChildItem -LiteralPath $Destination -Recurse -Filter *.zip -File) {
        $innerDir = Join-Path $inner.DirectoryName ($inner.BaseName + '_zip')
        Expand-ZipChecked -Archive $inner.FullName -Destination $innerDir -Depth ($Depth + 1)
        Remove-Item -LiteralPath $inner.FullName -Force
    }
}

function Invoke-Scan([string]$Target) {
    Write-Report '===== Pre-install scan =====' 'Cyan'
    Write-Report ("Target: {0}" -f $Target)
    if (-not (Test-Path -LiteralPath $Target)) { throw "File or folder not found: $Target" }

    $tmp = $null
    $root = $Target
    $item = Get-Item -LiteralPath $Target
    try {
        if (-not $item.PSIsContainer) {
            $ext = $item.Extension.ToLowerInvariant()
            if ($ext -eq '.zip') {
                $tmp = Join-Path $env:TEMP ('DriverScan_' + [guid]::NewGuid().ToString('N'))
                New-Item -ItemType Directory -Path $tmp | Out-Null
                Expand-ZipChecked -Archive $item.FullName -Destination $tmp -Depth 1
                $root = $tmp
            } elseif ($ext -in '.sys', '.inf') {
                $root = $item.DirectoryName
            } else {
                $s = Get-SignatureInfo $item.FullName
                Write-Report ("Installer {0}: signer {1} | signature {2}" -f $ext, $s.Signer, $s.Status)
                Write-Report 'This installer type cannot be inspected without running it (MSI included: even an administrative install can run custom actions).' 'Yellow'
                Write-Report '-> Use -Snapshot before installing and -Compare afterwards.' 'Yellow'
                return
            }
        }

        $sys = @(Get-ChildItem -LiteralPath $root -Recurse -Include *.sys -File)
        $kernelInfs = @(Get-ChildItem -LiteralPath $root -Recurse -Include *.inf -File |
                Where-Object { Test-KernelDriverInf -Content (Get-Content -LiteralPath $_.FullName -Raw) })

        Write-Report ''
        if ($sys.Count -eq 0 -and $kernelInfs.Count -eq 0) {
            Write-Report 'No kernel driver found in this package.' 'Green'
            Write-Report '(An installer can still download one while it runs: -Snapshot / -Compare is the reliable check.)'
            return
        }
        Write-Report ("WARNING: {0} kernel driver file(s) (.sys) and {1} driver install file(s) (.inf)." -f $sys.Count, $kernelInfs.Count) 'Red'
        Write-Report 'These run inside the Windows kernel. With memory integrity on, incompatible ones are blocked.' 'Yellow'
        Write-Report ''
        Write-Report 'Driver files:' 'Cyan'
        foreach ($f in $sys) { Write-Driver $f.Name $f.FullName }
        if ($kernelInfs.Count) {
            Write-Report ''
            Write-Report '.inf files that install a driver service:' 'Cyan'
            foreach ($i in $kernelInfs) { Write-Report ('  - ' + $i.FullName.Substring($root.Length).TrimStart('\')) 'Yellow' }
        }
    } finally {
        if ($tmp -and (Test-Path -LiteralPath $tmp)) { Remove-Item -LiteralPath $tmp -Recurse -Force }
    }
}

function Invoke-Snapshot {
    if (-not (Test-Administrator)) { throw '-Snapshot must run as administrator, so the baseline is stored where only administrators can change it.' }
    $state = Get-DriverState
    New-AdminOnlyDirectory -Path $stateDir -Confirm:$false
    $state | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $snapshotFile -Encoding UTF8
    Write-Host ("Snapshot saved: {0} kernel drivers, {1} third-party driver packages." -f $state.Drivers.Count, $state.Packages.Count) -ForegroundColor Green
    Write-Host 'Install the software, then run: .\Test-DriverInstall.ps1 -Compare' -ForegroundColor Cyan
}

function Invoke-Compare {
    if (-not (Test-Administrator)) { throw '-Compare must run as administrator (it reads the protected baseline).' }
    if (-not (Test-Path -LiteralPath $snapshotFile)) { throw 'No snapshot found. Run .\Test-DriverInstall.ps1 -Snapshot first.' }
    $before = Get-Content -LiteralPath $snapshotFile -Raw | ConvertFrom-Json
    $after = Get-DriverState
    $diff = Compare-DriverSnapshot -Before $before -After $after

    Write-Report '===== Before / after comparison =====' 'Cyan'
    Write-Report ("Snapshot taken: {0}" -f $before.Date)
    Write-Report ''
    if (-not ($diff.Added.Count + $diff.PathChanged.Count + $diff.Replaced.Count + $diff.NewPackages.Count)) {
        Write-Report 'No kernel driver was added, moved or replaced.' 'Green'
    }
    if ($diff.Added.Count) {
        Write-Report ("NEW kernel drivers: {0}" -f $diff.Added.Count) 'Red'
        foreach ($d in $diff.Added) { Write-Driver ("{0} ({1})" -f $d.Name, $d.DisplayName) $d.Path (" | state: {0}, start: {1}" -f $d.State, $d.StartMode) }
    }
    if ($diff.PathChanged.Count) {
        Write-Report ''
        Write-Report ("Existing drivers now loading another file: {0}" -f $diff.PathChanged.Count) 'Yellow'
        foreach ($d in $diff.PathChanged) { Write-Driver $d.Name $d.Path }
    }
    if ($diff.Replaced.Count) {
        Write-Report ''
        Write-Report ("Driver files replaced in place (SHA-256 changed): {0}" -f $diff.Replaced.Count) 'Yellow'
        foreach ($d in $diff.Replaced) { Write-Driver $d.Name $d.Path }
    }
    if ($diff.NewPackages.Count) {
        Write-Report ''
        Write-Report ("New third-party driver packages: {0}" -f $diff.NewPackages.Count) 'Yellow'
        foreach ($p in $diff.NewPackages) { Write-Report ("  - {0} | original: {1} | provider: {2}" -f $p.Inf, $p.Original, $p.Provider) 'Yellow' }
    }
    Write-Report ''
    if ($diff.HvciChanged) {
        Write-Report ("WARNING: memory integrity changed during the installation (before: {0}, now: {1})." -f $before.Hvci, $after.Hvci) 'Red'
    } else {
        Write-Report ("Memory integrity: {0} (unchanged)." -f $(if ($after.Hvci) { 'running' } else { 'not running' }))
    }
}

switch ($PSCmdlet.ParameterSetName) {
    'Scan' { Invoke-Scan $Scan }
    'Snapshot' { Invoke-Snapshot }
    'Compare' { Invoke-Compare }
    default {
        Write-Host 'Usage:' -ForegroundColor Cyan
        Write-Host '  .\Test-DriverInstall.ps1 -Scan <file or folder> [-ReportPath report.txt]'
        Write-Host '  .\Test-DriverInstall.ps1 -Snapshot            (as administrator, before installing)'
        Write-Host '  .\Test-DriverInstall.ps1 -Compare [-ReportPath report.txt]   (as administrator, after)'
    }
}

if ($ReportPath -and $report.Count) {
    $report | Set-Content -LiteralPath $ReportPath -Encoding UTF8
    Write-Host "Report written: $ReportPath" -ForegroundColor Green
}
