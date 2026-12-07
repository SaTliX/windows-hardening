#Requires -Version 5.1
<#
.SYNOPSIS
    Adds "Check on VirusTotal" to the classic right-click menu of files.

.DESCRIPTION
    The menu computes the file's SHA-256 locally and opens
    https://www.virustotal.com/gui/file/<hash> in the browser. Only the hash
    leaves the PC, never the file.

    Run it WITHOUT elevation: the menu lives in HKCU, so it must be installed
    by the user who will use it (an elevated run under another administrator
    account would install it into the wrong profile).

.PARAMETER Uninstall
    Removes the menu entry and its helper script.

.EXAMPLE
    .\Install-VirusTotalMenu.ps1
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Uninstall)

$ErrorActionPreference = 'Stop'
$dir = Join-Path $env:LOCALAPPDATA 'WindowsHardening\VirusTotalMenu'
$helper = Join-Path $dir 'Open-VirusTotal.ps1'
$menuKey = 'Software\Classes\*\shell\VirusTotal'

if ($Uninstall) {
    if ($PSCmdlet.ShouldProcess("HKCU\$menuKey", 'Remove menu entry')) {
        [Microsoft.Win32.Registry]::CurrentUser.DeleteSubKeyTree($menuKey, $false)
        Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue
        Write-Host 'VirusTotal menu removed.' -ForegroundColor Green
    }
    return
}

$principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning 'Running elevated: the menu will only appear for the account running this script.'
}

if (-not $PSCmdlet.ShouldProcess("HKCU\$menuKey", 'Install menu entry')) { return }
New-Item -ItemType Directory -Force -Path $dir | Out-Null
@'
param([Parameter(Mandatory)][string]$Path)
try {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash
    if ($hash -notmatch '^[0-9A-F]{64}$') { throw 'Unexpected hash' }
    Start-Process ('https://www.virustotal.com/gui/file/' + $hash)
} catch {
    Add-Type -AssemblyName PresentationFramework
    [System.Windows.MessageBox]::Show('Could not compute the hash of this file.', 'VirusTotal') | Out-Null
}
'@ | Set-Content -LiteralPath $helper -Encoding ASCII

$key = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey($menuKey)
try {
    $key.SetValue('', 'Check on VirusTotal')
    $key.SetValue('Icon', 'shell32.dll,23')
} finally { $key.Close() }
$command = [Microsoft.Win32.Registry]::CurrentUser.CreateSubKey("$menuKey\command")
try {
    # The file path is passed as a separate -File argument, never inside a -Command string.
    $command.SetValue('', ('powershell.exe -NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy RemoteSigned -File "{0}" "%1"' -f $helper))
} finally { $command.Close() }
Write-Host 'Installed: right-click a file > Show more options > Check on VirusTotal.' -ForegroundColor Green
