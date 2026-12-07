#Requires -Version 5.1
<#
.SYNOPSIS
    Schedules Get-ComponentUpdate.ps1 every 4 weeks for the current user.

.DESCRIPTION
    Creates a scheduled task for the current account only, with standard
    (non-elevated) rights and a hidden window. If the PC is off at the
    scheduled time, the check runs at the next opportunity.

    The task runs PowerShell with -ExecutionPolicy RemoteSigned rather than
    Bypass, and this script does not remove the "downloaded from the Internet"
    mark from files: if the repository files still carry it, review them and
    unblock them yourself (Unblock-File) before registering the task.

.PARAMETER Unregister
    Removes the scheduled task.

.EXAMPLE
    .\Register-ComponentUpdateTask.ps1 -WhatIf
#>
[CmdletBinding(SupportsShouldProcess)]
param([switch]$Unregister)

$ErrorActionPreference = 'Stop'
$TaskName = 'WindowsHardening - component update check'

if ($Unregister) {
    if ($PSCmdlet.ShouldProcess($TaskName, 'Unregister scheduled task')) {
        Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
        Write-Host 'Scheduled task removed.' -ForegroundColor Green
    }
    return
}

$script = Join-Path $PSScriptRoot 'Get-ComponentUpdate.ps1'
$module = Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1'
foreach ($file in $script, $module) {
    if (-not (Test-Path -LiteralPath $file)) { throw "Missing file: $file" }
    if (Get-Item -LiteralPath $file -Stream 'Zone.Identifier' -ErrorAction SilentlyContinue) {
        throw "$file is marked as downloaded from the Internet. Review it, then run Unblock-File on it."
    }
}

$action = New-ScheduledTaskAction -Execute 'powershell.exe' `
    -Argument "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -WindowStyle Hidden -File `"$script`""
$trigger = New-ScheduledTaskTrigger -Weekly -WeeksInterval 4 -DaysOfWeek Sunday -At '12:00'
$settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -RunOnlyIfNetworkAvailable `
    -ExecutionTimeLimit (New-TimeSpan -Minutes 15) -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
$principal = New-ScheduledTaskPrincipal -UserId ([Security.Principal.WindowsIdentity]::GetCurrent().Name) `
    -LogonType Interactive -RunLevel Limited

if ($PSCmdlet.ShouldProcess($TaskName, 'Register scheduled task')) {
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $trigger -Settings $settings -Principal $principal -Force `
        -Description 'Checks for newer GPU, BIOS, chipset and network/audio driver releases. Downloads and installs nothing.' | Out-Null
    Write-Host "Scheduled task created: '$TaskName' (every 4 weeks, Sunday 12:00)." -ForegroundColor Green
    Write-Host "Run it now with: Start-ScheduledTask -TaskName '$TaskName'"
}
