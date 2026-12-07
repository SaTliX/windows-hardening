#Requires -Version 5.1
<#
.SYNOPSIS
    Shows what the ASR rules actually blocked or audited. Read-only.

.DESCRIPTION
    Reads the Microsoft Defender operational log: event 1121 means a rule in
    block mode stopped something, event 1122 means a rule in audit mode would
    have. Use it after Enable-DefenderHardening.ps1 to confirm the rules are
    enforced and to see whether the audit-mode rule would break software you
    use before switching it to block mode.

.PARAMETER Days
    How far back to look. Default: 30.

.EXAMPLE
    .\Get-AsrEvent.ps1 -Days 7 | Format-Table -AutoSize
#>
[CmdletBinding()]
param([ValidateRange(1, 365)][int]$Days = 30)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1') -Force

$filter = @{
    LogName   = 'Microsoft-Windows-Windows Defender/Operational'
    Id        = 1121, 1122
    StartTime = (Get-Date).AddDays(-$Days)
}
try {
    $events = @(Get-WinEvent -FilterHashtable $filter)
} catch [System.Exception] {
    if ($_.FullyQualifiedErrorId -like 'NoMatchingEventsFound*') { $events = @() } else { throw }
}

ConvertFrom-AsrEvent -AsrEvent $events
if (-not $events.Count) { Write-Host "No ASR block or audit event in the last $Days days." -ForegroundColor Green }
