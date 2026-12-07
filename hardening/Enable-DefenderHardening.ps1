#Requires -Version 5.1
#Requires -RunAsAdministrator
<#
.SYNOPSIS
    Tightens Microsoft Defender with features already built into Windows.

.DESCRIPTION
    1. Saves the current settings once, so Undo-DefenderHardening.ps1 can restore them.
    2. Enables 14 Attack Surface Reduction (ASR) rules in block mode and 1 in audit mode.
    3. Enables potentially unwanted application (PUA) blocking.
    4. Raises the cloud block level to High.
    5. Enables Microsoft's vulnerable driver blocklist.
    6. Reads the configuration back from Windows and reports what is actually in force.

    Nothing is installed and nothing new runs in the background. The backup is
    stored under %ProgramData%\WindowsHardening\Defender with an ACL that only
    allows Administrators and SYSTEM, because the undo script trusts it while
    running elevated.

.EXAMPLE
    .\Enable-DefenderHardening.ps1 -WhatIf
    Shows what would change without changing anything.

.EXAMPLE
    .\Enable-DefenderHardening.ps1
#>
[CmdletBinding(SupportsShouldProcess, ConfirmImpact = 'High')]
param()

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1') -Force

$stateDir = Get-ProtectedStateDirectory -Name 'Defender'
$backupFile = Join-Path $stateDir 'backup.json'
$ciKey = 'HKLM:\SYSTEM\CurrentControlSet\Control\CI\Config'
$failures = 0

# --- 0. ASR rules only work when Defender is the active antivirus
$status = Get-MpComputerStatus
if ($status.AMRunningMode -ne 'Normal') {
    Write-Error ("Microsoft Defender is not the active antivirus (mode: {0}). Nothing was changed." -f $status.AMRunningMode)
    exit 1
}

# --- 1. Backup, only the first time, so the original state is kept
if (Test-Path -LiteralPath $backupFile) {
    Write-Host "Original backup already present, kept: $backupFile" -ForegroundColor Yellow
} elseif ($PSCmdlet.ShouldProcess($backupFile, 'Save current Defender settings')) {
    $blocklist = $null
    $ci = Get-ItemProperty -Path $ciKey -ErrorAction SilentlyContinue
    if ($ci -and ($ci.PSObject.Properties.Name -contains 'VulnerableDriverBlocklistEnable')) {
        $blocklist = [int]$ci.VulnerableDriverBlocklistEnable
    }
    New-AdminOnlyDirectory -Path $stateDir -Confirm:$false
    ConvertTo-DefenderBackup -Preference (Get-MpPreference) -DriverBlocklist $blocklist |
        ConvertTo-Json -Depth 3 | Set-Content -LiteralPath $backupFile -Encoding UTF8
    Write-Host "Original settings saved: $backupFile" -ForegroundColor Green
}

# --- 2. ASR rules
foreach ($rule in Get-AsrRuleCatalog) {
    if (-not $PSCmdlet.ShouldProcess($rule.Name, "Set ASR rule to $($rule.Mode)")) { continue }
    try {
        Add-MpPreference -AttackSurfaceReductionRules_Ids $rule.Id -AttackSurfaceReductionRules_Actions $rule.Mode
    } catch {
        $failures++
        Write-Warning ("ASR rule failed ({0}): {1}" -f $rule.Name, $_.Exception.Message)
    }
}

# --- 3 and 4. PUA blocking and cloud block level
if ($PSCmdlet.ShouldProcess('PUAProtection', 'Enable')) {
    try { Set-MpPreference -PUAProtection Enabled } catch { $failures++; Write-Warning "PUA protection failed: $($_.Exception.Message)" }
}
if ($PSCmdlet.ShouldProcess('CloudBlockLevel', 'Set to High')) {
    try { Set-MpPreference -CloudBlockLevel High } catch { $failures++; Write-Warning "Cloud block level failed: $($_.Exception.Message)" }
}

# --- 5. Vulnerable driver blocklist
if ($PSCmdlet.ShouldProcess($ciKey, 'Set VulnerableDriverBlocklistEnable = 1')) {
    try {
        if (-not (Test-Path $ciKey)) { New-Item -Path $ciKey -Force | Out-Null }
        New-ItemProperty -Path $ciKey -Name 'VulnerableDriverBlocklistEnable' -Value 1 -PropertyType DWord -Force | Out-Null
    } catch { $failures++; Write-Warning "Driver blocklist failed: $($_.Exception.Message)" }
}

# --- 6. Report the state actually in force, read back from Windows
$pref = Get-MpPreference
Write-Host ''
Write-Host 'ASR rules:' -ForegroundColor Cyan
foreach ($state in Get-AsrRuleState -ConfiguredIds $pref.AttackSurfaceReductionRules_Ids -ConfiguredActions $pref.AttackSurfaceReductionRules_Actions) {
    $color = if ($state.Compliant) { 'Green' } else { 'Red' }
    Write-Host ('  [{0,-8}] {1}' -f $state.State, $state.Name) -ForegroundColor $color
}
Write-Host ''
Write-Host ('PUA protection        : {0}' -f @{ 0 = 'Disabled'; 1 = 'Enabled'; 2 = 'Audit' }[[int]$pref.PUAProtection])
Write-Host ('Cloud block level     : {0} (2 = High)' -f $pref.CloudBlockLevel)
if ([int]$pref.MAPSReporting -eq 0) {
    Write-Warning 'Cloud-delivered protection (MAPS) is off. Several ASR rules and the cloud block level depend on it.'
}
$blocklistNow = (Get-ItemProperty -Path $ciKey -ErrorAction SilentlyContinue).VulnerableDriverBlocklistEnable
Write-Host ('Driver blocklist      : {0}' -f $(if ($blocklistNow -eq 1) { 'Enabled' } else { 'Disabled' }))

# HVCI is reported, not changed: enabling it can break old drivers and needs a reboot.
$deviceGuard = Get-CimInstance -ClassName Win32_DeviceGuard -Namespace 'root\Microsoft\Windows\DeviceGuard' -ErrorAction SilentlyContinue
$hvci = $deviceGuard -and (@($deviceGuard.SecurityServicesRunning) -contains 2)
Write-Host ('Memory integrity/HVCI : {0}' -f $(if ($hvci) { 'Running' } else { 'Not running (enable it in Windows Security > Device security > Core isolation)' }))

Write-Host ''
Write-Host 'Restart Windows for every change to apply.' -ForegroundColor Green
Write-Host 'Check enforcement later with tools\Get-AsrEvent.ps1; undo with hardening\Undo-DefenderHardening.ps1.' -ForegroundColor Cyan
if ($failures) { exit 2 }
