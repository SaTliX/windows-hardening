#Requires -Version 5.1
<#
  Shared, side-effect-free logic for the scripts of this repository.
  Everything that decides *what* to do lives here so it can be unit-tested
  with Pester; the scripts only read the system and apply the decisions.
#>

Set-StrictMode -Version Latest

# ============================================================== Defender hardening

# Attack Surface Reduction rules applied by Enable-DefenderHardening.ps1.
# GUIDs from Microsoft's ASR rules reference. One rule is kept in audit mode
# because it blocks legitimate but rare software too often.
$script:AsrRules = @(
    @{ Id = '56a863a9-875e-4185-98a7-b882c64b5ce5'; Mode = 'Enabled';   Name = 'Block abuse of exploited vulnerable signed drivers' }
    @{ Id = '9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'; Mode = 'Enabled';   Name = 'Block credential stealing from LSASS' }
    @{ Id = 'e6db77e5-3df2-4cf1-b95a-636979351e5b'; Mode = 'Enabled';   Name = 'Block persistence through WMI event subscription' }
    @{ Id = 'd3e037e1-3eb8-44c8-a917-57927947596d'; Mode = 'Enabled';   Name = 'Block JavaScript or VBScript from launching downloaded content' }
    @{ Id = '5beb7efe-fd9a-4556-801d-275e5ffc04cc'; Mode = 'Enabled';   Name = 'Block execution of potentially obfuscated scripts' }
    @{ Id = 'be9ba2d9-53ea-4cdc-84e5-9b1eeee46550'; Mode = 'Enabled';   Name = 'Block executable content from email client and webmail' }
    @{ Id = 'b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4'; Mode = 'Enabled';   Name = 'Block untrusted and unsigned processes that run from USB' }
    @{ Id = 'c1db55ab-c21a-4637-bb3f-a12568109d35'; Mode = 'Enabled';   Name = 'Use advanced protection against ransomware' }
    @{ Id = 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'; Mode = 'Enabled';   Name = 'Block Office applications from creating child processes' }
    @{ Id = '3b576869-a4ec-4529-8536-b80a7769e899'; Mode = 'Enabled';   Name = 'Block Office applications from creating executable content' }
    @{ Id = '75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84'; Mode = 'Enabled';   Name = 'Block Office applications from injecting code into other processes' }
    @{ Id = '92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'; Mode = 'Enabled';   Name = 'Block Win32 API calls from Office macros' }
    @{ Id = '26190899-1602-49e8-8b27-eb1d0a1ce869'; Mode = 'Enabled';   Name = 'Block Office communication applications from creating child processes' }
    @{ Id = '7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c'; Mode = 'Enabled';   Name = 'Block Adobe Reader from creating child processes' }
    @{ Id = '01443614-cd74-433a-b99e-2ecdc07bfc25'; Mode = 'AuditMode'; Name = 'Block executables unless they meet a prevalence, age or trusted list criterion' }
)

function Get-AsrRuleCatalog {
    <# Returns the ASR rules this repository manages. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param()
    foreach ($rule in $script:AsrRules) { [pscustomobject]$rule }
}

function ConvertTo-AsrStateName {
    <# Maps a Defender ASR action value to a readable state. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][AllowNull()][object]$Action)
    $names = @{ 0 = 'Disabled'; 1 = 'Block'; 2 = 'Audit'; 5 = 'NotConfigured'; 6 = 'Warn' }
    if ($null -eq $Action) { return 'Absent' }
    $value = [int]$Action
    if ($names.ContainsKey($value)) { return $names[$value] }
    return "Unknown($value)"
}

function Get-AsrRuleState {
    <# Joins the managed rules with the IDs/actions currently configured in Defender. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [AllowNull()][AllowEmptyCollection()][object[]]$ConfiguredIds,
        [AllowNull()][AllowEmptyCollection()][object[]]$ConfiguredActions
    )
    $ids = @($ConfiguredIds | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $actions = @($ConfiguredActions)
    foreach ($rule in Get-AsrRuleCatalog) {
        $index = [array]::IndexOf($ids, $rule.Id)
        $action = if ($index -ge 0 -and $index -lt $actions.Count) { $actions[$index] } else { $null }
        $state = ConvertTo-AsrStateName -Action $action
        $expected = if ($rule.Mode -eq 'AuditMode') { 'Audit' } else { 'Block' }
        [pscustomobject]@{ Id = $rule.Id; Name = $rule.Name; State = $state; Compliant = ($state -eq $expected) }
    }
}

function ConvertFrom-AsrEvent {
    <#
      Turns Defender events 1121 (blocked) and 1122 (audited) into objects
      naming the rule, the blocked file and the process that triggered it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowEmptyCollection()][object[]]$AsrEvent)
    $names = @{}
    foreach ($rule in Get-AsrRuleCatalog) { $names[$rule.Id] = $rule.Name }
    foreach ($e in $AsrEvent) {
        $data = @{}
        foreach ($d in ([xml]$e.ToXml()).Event.EventData.Data) { $data[$d.Name] = $d.'#text' }
        $ruleId = ([string]$data['ID']).ToLowerInvariant()
        [pscustomobject]@{
            Time    = $e.TimeCreated
            Action  = $(if ($e.Id -eq 1121) { 'Blocked' } elseif ($e.Id -eq 1122) { 'Audited' } else { "Event $($e.Id)" })
            Rule    = $(if ($names.ContainsKey($ruleId)) { $names[$ruleId] } else { $ruleId })
            Path    = $data['Path']
            Process = $data['Process Name']
        }
    }
}

function ConvertTo-DefenderBackup {
    <# Captures the settings that Enable-DefenderHardening.ps1 is about to change. #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param(
        [Parameter(Mandatory)][object]$Preference,
        [AllowNull()][Nullable[int]]$DriverBlocklist
    )
    [pscustomobject]@{
        SchemaVersion   = 1
        Date            = (Get-Date).ToString('o')
        AsrIds          = @($Preference.AttackSurfaceReductionRules_Ids | Where-Object { $null -ne $_ } | ForEach-Object { ([string]$_).ToLowerInvariant() })
        AsrActions      = @($Preference.AttackSurfaceReductionRules_Actions | Where-Object { $null -ne $_ } | ForEach-Object { [int]$_ })
        PUAProtection   = [int]$Preference.PUAProtection
        CloudBlockLevel = [int]$Preference.CloudBlockLevel
        DriverBlocklist = $DriverBlocklist
    }
}

function Test-DefenderBackup {
    <#
      Validates a backup before the undo script (running as administrator)
      trusts it: known schema, ASR arrays of equal length, values in range.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][AllowNull()][object]$Backup)
    if ($null -eq $Backup) { return $false }
    $names = @($Backup.PSObject.Properties.Name)
    foreach ($required in 'SchemaVersion', 'AsrIds', 'AsrActions', 'PUAProtection', 'CloudBlockLevel') {
        if ($names -notcontains $required) { return $false }
    }
    if ($Backup.SchemaVersion -ne 1) { return $false }
    $ids = @($Backup.AsrIds); $actions = @($Backup.AsrActions)
    if ($ids.Count -ne $actions.Count) { return $false }
    foreach ($id in $ids) { if ([string]$id -notmatch '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$') { return $false } }
    foreach ($a in $actions) { if (@(0, 1, 2, 5, 6) -notcontains [int]$a) { return $false } }
    if (@(0, 1, 2) -notcontains [int]$Backup.PUAProtection) { return $false }
    if (@(0, 1, 2, 4, 6) -notcontains [int]$Backup.CloudBlockLevel) { return $false }
    if ($names -contains 'DriverBlocklist' -and $null -ne $Backup.DriverBlocklist -and @(0, 1) -notcontains [int]$Backup.DriverBlocklist) { return $false }
    return $true
}

function Get-AsrRestorePlan {
    <#
      For every managed rule: restore its previous action if it existed before
      hardening, otherwise remove it.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object]$Backup)
    $oldIds = @($Backup.AsrIds | ForEach-Object { ([string]$_).ToLowerInvariant() })
    $oldActions = @($Backup.AsrActions)
    foreach ($rule in Get-AsrRuleCatalog) {
        $index = [array]::IndexOf($oldIds, $rule.Id)
        if ($index -ge 0) {
            [pscustomobject]@{ Id = $rule.Id; Operation = 'Set'; Action = [int]$oldActions[$index] }
        } else {
            [pscustomobject]@{ Id = $rule.Id; Operation = 'Remove'; Action = $null }
        }
    }
}

# ============================================================== Component updates

function ConvertTo-ComponentVersion {
    <# Keeps the digit groups of a version string: "V1125.27.50.919" -> 1125.27.50.919. #>
    [CmdletBinding()]
    [OutputType([version])]
    param([AllowNull()][AllowEmptyString()][string]$Text)
    if ([string]::IsNullOrWhiteSpace($Text)) { return $null }
    $groups = @([regex]::Matches($Text, '\d+') | ForEach-Object { [int64]$_.Value })
    if ($groups.Count -eq 0) { return $null }
    while ($groups.Count -lt 2) { $groups += 0 }
    if ($groups.Count -gt 4) { $groups = $groups[0..3] }
    if (@($groups | Where-Object { $_ -gt [int]::MaxValue }).Count) { return $null }
    return [version]($groups -join '.')
}

function Compare-ComponentVersion {
    <# Returns UpdateAvailable, UpToDate or Unknown. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][string]$Installed, [AllowNull()][string]$Latest)
    $a = ConvertTo-ComponentVersion $Installed
    $b = ConvertTo-ComponentVersion $Latest
    if ($null -eq $a -or $null -eq $b) { return 'Unknown' }
    if ($b -gt $a) { return 'UpdateAvailable' }
    return 'UpToDate'
}

function ConvertFrom-NvidiaDriverVersion {
    <# Windows reports NVIDIA drivers as 32.0.16.2140; NVIDIA publishes 621.40. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$WindowsVersion)
    $digits = $WindowsVersion -replace '\D', ''
    if ($digits.Length -lt 5) { return $null }
    $tail = $digits.Substring($digits.Length - 5)
    return '{0}.{1}' -f $tail.Substring(0, 3), $tail.Substring(3, 2)
}

function Test-AllowedUrl {
    <# Only HTTPS requests to an explicitly allowed host are permitted. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([Parameter(Mandatory)][string]$Url, [Parameter(Mandatory)][string[]]$AllowedHosts)
    $uri = $null
    if (-not [uri]::TryCreate($Url, [UriKind]::Absolute, [ref]$uri)) { return $false }
    return ($uri.Scheme -eq 'https' -and $AllowedHosts -contains $uri.Host.ToLowerInvariant())
}

# ============================================================== Kernel driver audit

function Resolve-DriverPath {
    <# Normalises the many path forms Windows uses for driver images. #>
    [CmdletBinding()]
    [OutputType([string])]
    param([AllowNull()][AllowEmptyString()][string]$Path, [string]$WindowsDirectory = $env:WINDIR)
    if ([string]::IsNullOrWhiteSpace($Path)) { return $null }
    $p = $Path.Trim().Trim('"')
    $p = $p -replace '^\\\?\?\\', ''
    $p = $p -replace '^(?i)\\SystemRoot\\', ($WindowsDirectory.TrimEnd('\') + '\')
    $p = $p -replace '^(?i)System32\\', ($WindowsDirectory.TrimEnd('\') + '\System32\')
    return $p
}

function ConvertFrom-PnpUtilOutput {
    <# Parses `pnputil /enum-drivers` (English or French Windows). #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([AllowEmptyCollection()][string[]]$Lines)
    $current = $null
    foreach ($line in $Lines) {
        if ($line -match '^\s*[^:]+:\s*(oem\d+\.inf)\s*$') {
            if ($current) { [pscustomobject]$current }
            $current = [ordered]@{ Inf = $Matches[1]; Original = $null; Provider = $null }
            continue
        }
        if (-not $current) { continue }
        if ($line -match '^\s*[^:]*(Original|origine)[^:]*:\s*(.+)$') { $current.Original = $Matches[2].Trim() }
        elseif ($line -match '^\s*[^:]*(Provider|Fournisseur)[^:]*:\s*(.+)$') { $current.Provider = $Matches[2].Trim() }
    }
    if ($current) { [pscustomobject]$current }
}

function Test-KernelDriverInf {
    <# True if an INF file installs a kernel-mode service. #>
    [CmdletBinding()]
    [OutputType([bool])]
    param([AllowEmptyString()][string]$Content)
    return ($Content -match '(?im)^\s*ServiceType\s*=\s*(1|0x0*1|%SERVICE_KERNEL_DRIVER%)\s*(;.*)?$' -or
            $Content -match '(?im)^\s*AddService\s*=')
}

function Compare-DriverSnapshot {
    <#
      Differences between two driver snapshots: new drivers, drivers whose
      image path changed, and drivers whose file content changed (same path,
      different SHA-256), plus new third-party driver packages.
    #>
    [CmdletBinding()]
    [OutputType([pscustomobject])]
    param([Parameter(Mandatory)][object]$Before, [Parameter(Mandatory)][object]$After)
    $old = @{}
    foreach ($d in @($Before.Drivers)) { $old[$d.Name] = $d }
    $added = New-Object System.Collections.Generic.List[object]
    $moved = New-Object System.Collections.Generic.List[object]
    $replaced = New-Object System.Collections.Generic.List[object]
    foreach ($d in @($After.Drivers)) {
        if (-not $old.ContainsKey($d.Name)) { $added.Add($d); continue }
        $previous = $old[$d.Name]
        if ($previous.Path -ne $d.Path) { $moved.Add($d) }
        elseif ($previous.Sha256 -and $d.Sha256 -and $previous.Sha256 -ne $d.Sha256) { $replaced.Add($d) }
    }
    $oldInfs = @{}
    foreach ($i in @($Before.Packages)) { $oldInfs[$i.Inf] = $true }
    [pscustomobject]@{
        Added       = $added.ToArray()
        PathChanged = $moved.ToArray()
        Replaced    = $replaced.ToArray()
        NewPackages = @(@($After.Packages) | Where-Object { $_ -and -not $oldInfs.ContainsKey($_.Inf) })
        HvciChanged = ($Before.Hvci -ne $After.Hvci)
    }
}

# ============================================================== Protected state folder

function Get-ProtectedStateDirectory {
    <#
      State written by an elevated script and read back by an elevated script
      must not live in a user-writable folder (%LOCALAPPDATA%): any process of
      the user could tamper with it.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param([Parameter(Mandatory)][string]$Name, [string]$Root = $env:ProgramData)
    return (Join-Path $Root (Join-Path 'WindowsHardening' $Name))
}

function New-AdminOnlyDirectory {
    <# Creates a directory readable and writable only by Administrators and SYSTEM. #>
    [CmdletBinding(SupportsShouldProcess)]
    param([Parameter(Mandatory)][string]$Path)
    if (-not $PSCmdlet.ShouldProcess($Path, 'Create admin-only directory')) { return }
    New-Item -ItemType Directory -Force -Path $Path | Out-Null
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $inherit = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
    foreach ($sid in 'S-1-5-32-544', 'S-1-5-18') {
        $identity = New-Object System.Security.Principal.SecurityIdentifier($sid)
        $rule = New-Object System.Security.AccessControl.FileSystemAccessRule($identity, 'FullControl', $inherit, 'None', 'Allow')
        $acl.AddAccessRule($rule)
    }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

Export-ModuleMember -Function *-*
