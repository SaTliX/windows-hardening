#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Restores the Defender settings saved by Enable-DefenderHardening.ps1.

.DESCRIPTION
    For every ASR rule managed by this repository, restores its previous action
    if it existed before hardening, otherwise removes it. Restores PUA
    protection, cloud block level and the vulnerable driver blocklist. The
    backup is validated before use and archived afterwards.

.EXAMPLE
    .\Undo-DefenderHardening.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param()

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1') -Force

$stateDir = Get-ProtectedStateDirectory -Name 'Defender'
$backupFile = Join-Path $stateDir 'backup.json'
$ciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
$failures = 0

if (-not (Test-Path -LiteralPath $backupFile)) {
    Write-Error "No backup found ($backupFile). Nothing to undo."
    exit 1
}
$backup = Get-Content -LiteralPath $backupFile -Raw | ConvertFrom-Json
if (-not (Test-DefenderBackup -Backup $backup)) {
    Write-Error "The backup at $backupFile is malformed or was modified. Nothing was changed."
    exit 1
}

foreach ($step in Get-AsrRestorePlan -Backup $backup) {
    if (-not $PSCmdlet.ShouldProcess($step.Id, "$($step.Operation) ASR rule")) { continue }
    try {
        if ($step.Operation -eq 'Set') {
            Add-MpPreference -AttackSurfaceReductionRules_Ids $step.Id -AttackSurfaceReductionRules_Actions $step.Action
        } else {
            Remove-MpPreference -AttackSurfaceReductionRules_Ids $step.Id
        }
    } catch {
        $failures++
        Write-Warning ("ASR rule {0}: {1}" -f $step.Id, $_.Exception.Message)
    }
}

$puaNames = @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'AuditMode' }
$cloudNames = @{ 0 = 'Default'; 1 = 'Moderate'; 2 = 'High'; 4 = 'HighPlus'; 6 = 'ZeroTolerance' }
if ($PSCmdlet.ShouldProcess('PUAProtection', 'Restore')) {
    try { Set-MpPreference -PUAProtection $puaNames[[int]$backup.PUAProtection] } catch { $failures++; Write-Warning "PUA: $($_.Exception.Message)" }
}
if ($PSCmdlet.ShouldProcess('CloudBlockLevel', 'Restore')) {
    try { Set-MpPreference -CloudBlockLevel $cloudNames[[int]$backup.CloudBlockLevel] } catch { $failures++; Write-Warning "Cloud block level: $($_.Exception.Message)" }
}
if ($PSCmdlet.ShouldProcess($ciKey, 'Restore VulnerableDriverBlocklistEnable')) {
    try {
        if ($null -eq $backup.DriverBlocklist) {
            Remove-ItemProperty -Path $ciKey -Name 'VulnerableDriverBlocklistEnable' -ErrorAction SilentlyContinue
        } else {
            New-ItemProperty -Path $ciKey -Name 'VulnerableDriverBlocklistEnable' -Value ([int]$backup.DriverBlocklist) -PropertyType DWord -Force | Out-Null
        }
    } catch { $failures++; Write-Warning "Driver blocklist: $($_.Exception.Message)" }
}

if ($failures) {
    Write-Warning "$failures setting(s) could not be restored; the backup is kept so the script can be run again."
    exit 2
}
if ($PSCmdlet.ShouldProcess($backupFile, 'Archive backup')) {
    Rename-Item -LiteralPath $backupFile -NewName ('backup-restored-{0}.json' -f (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
Write-Host 'Original settings restored. Restart Windows.' -ForegroundColor Green
