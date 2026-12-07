#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.5.0' }

BeforeAll {
    $script:Root = Split-Path $PSScriptRoot -Parent
    Import-Module (Join-Path $Root 'src\WindowsHardening.psm1') -Force
}

Describe 'Repository scripts' {
    It '<_> parses without errors' -ForEach @(
        Get-ChildItem (Join-Path (Split-Path $PSScriptRoot -Parent) 'hardening'), (Join-Path (Split-Path $PSScriptRoot -Parent) 'tools'), (Join-Path (Split-Path $PSScriptRoot -Parent) 'src') -Include *.ps1, *.psm1 -Recurse |
            ForEach-Object { $_.FullName }
    ) {
        $errors = $null
        [System.Management.Automation.Language.Parser]::ParseFile($_, [ref]$null, [ref]$errors) | Out-Null
        $errors | Should -BeNullOrEmpty
    }

    It 'contains no personal path or hard-coded hardware' {
        $hits = Get-ChildItem $Root -Recurse -File -Include *.ps1, *.psm1, *.md |
            Where-Object FullName -NE $PSCommandPath |
            Select-String -Pattern 'C:\\Users\\[A-Za-z]', 'TUF GAMING', 'DualSense', 'RTX 5070'
        $hits | Should -BeNullOrEmpty
    }
}

Describe 'ASR rule catalog' {
    It 'has 15 unique, well-formed GUIDs' {
        $rules = @(Get-AsrRuleCatalog)
        $rules.Count | Should -Be 15
        @($rules.Id | Sort-Object -Unique).Count | Should -Be 15
        $rules.Id | ForEach-Object { $_ | Should -Match '^[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}$' }
    }

    It 'keeps only the prevalence rule in audit mode' {
        $audit = @(Get-AsrRuleCatalog | Where-Object Mode -EQ 'AuditMode')
        $audit.Count | Should -Be 1
        $audit[0].Id | Should -Be '01443614-cd74-433a-b99e-2ecdc07bfc25'
    }

    It 'maps action <Action> to <Name>' -ForEach @(
        @{ Action = 0; Name = 'Disabled' }, @{ Action = 1; Name = 'Block' }, @{ Action = 2; Name = 'Audit' }
        @{ Action = 6; Name = 'Warn' }, @{ Action = 9; Name = 'Unknown(9)' }, @{ Action = $null; Name = 'Absent' }
    ) {
        ConvertTo-AsrStateName -Action $Action | Should -Be $Name
    }

    It 'flags rules that are missing or in the wrong mode' {
        $ids = @(Get-AsrRuleCatalog).Id
        $actions = @(Get-AsrRuleCatalog | ForEach-Object { if ($_.Mode -eq 'AuditMode') { 2 } else { 1 } })
        $actions[0] = 2                                                    # block rule left in audit
        $state = @(Get-AsrRuleState -ConfiguredIds ($ids[0..13] | ForEach-Object { $_.ToUpperInvariant() }) -ConfiguredActions $actions[0..13])
        @($state | Where-Object { -not $_.Compliant }).Id | Should -Be @($ids[0], $ids[14])
        ($state | Where-Object Id -EQ $ids[14]).State | Should -Be 'Absent'
    }
}

Describe 'Defender backup and restore plan' {
    BeforeAll {
        $script:Pref = [pscustomobject]@{
            AttackSurfaceReductionRules_Ids     = @('D4F940AB-401B-4EFC-AADC-AD5F3C50688A', '11111111-2222-3333-4444-555555555555')
            AttackSurfaceReductionRules_Actions = @(2, 1)
            PUAProtection                       = 0
            CloudBlockLevel                     = 0
        }
    }

    It 'captures lower-cased ASR ids with their actions' {
        $b = ConvertTo-DefenderBackup -Preference $Pref -DriverBlocklist $null
        $b.AsrIds | Should -Be @('d4f940ab-401b-4efc-aadc-ad5f3c50688a', '11111111-2222-3333-4444-555555555555')
        $b.AsrActions | Should -Be @(2, 1)
        $b.DriverBlocklist | Should -BeNullOrEmpty
        Test-DefenderBackup -Backup $b | Should -BeTrue
    }

    It 'survives a JSON round trip' {
        $json = ConvertTo-DefenderBackup -Preference $Pref -DriverBlocklist 0 | ConvertTo-Json -Depth 3 | ConvertFrom-Json
        Test-DefenderBackup -Backup $json | Should -BeTrue
    }

    It 'handles a machine with no ASR rule configured' {
        $empty = [pscustomobject]@{ AttackSurfaceReductionRules_Ids = $null; AttackSurfaceReductionRules_Actions = $null; PUAProtection = 0; CloudBlockLevel = 0 }
        $b = ConvertTo-DefenderBackup -Preference $empty -DriverBlocklist $null | ConvertTo-Json -Depth 3 | ConvertFrom-Json
        Test-DefenderBackup -Backup $b | Should -BeTrue
        @(Get-AsrRestorePlan -Backup $b | Where-Object Operation -EQ 'Remove').Count | Should -Be 15
    }

    It 'rejects a tampered backup: <Case>' -ForEach @(
        @{ Case = 'null'; Patch = { $null } }
        @{ Case = 'unknown schema'; Patch = { param($b) $b.SchemaVersion = 2; $b } }
        @{ Case = 'arrays of different length'; Patch = { param($b) $b.AsrActions = @(1); $b } }
        @{ Case = 'invalid rule id'; Patch = { param($b) $b.AsrIds = @('x; Remove-Item C:\', 'y'); $b } }
        @{ Case = 'invalid action'; Patch = { param($b) $b.AsrActions = @(1, 42); $b } }
        @{ Case = 'invalid PUA value'; Patch = { param($b) $b.PUAProtection = 7; $b } }
        @{ Case = 'invalid blocklist value'; Patch = { param($b) $b.DriverBlocklist = 5; $b } }
    ) {
        $backup = ConvertTo-DefenderBackup -Preference $Pref -DriverBlocklist 1 | ConvertTo-Json -Depth 3 | ConvertFrom-Json
        Test-DefenderBackup -Backup (& $Patch $backup) | Should -BeFalse
    }

    It 'restores rules that existed and removes the others' {
        $plan = @(Get-AsrRestorePlan -Backup (ConvertTo-DefenderBackup -Preference $Pref -DriverBlocklist $null))
        $plan.Count | Should -Be 15
        $office = $plan | Where-Object Id -EQ 'd4f940ab-401b-4efc-aadc-ad5f3c50688a'
        $office.Operation | Should -Be 'Set'
        $office.Action | Should -Be 2
        @($plan | Where-Object Operation -EQ 'Remove').Count | Should -Be 14
        $plan.Id | Should -Not -Contain '11111111-2222-3333-4444-555555555555'   # never touches rules it does not manage
    }
}

Describe 'ASR events' {
    It 'names the rule and the blocked file' {
        $xml = '<Event xmlns="http://schemas.microsoft.com/win/2004/08/events/event"><EventData>' +
        '<Data Name="ID">9E6C4E1F-7D60-472F-BA1A-A39EF669E4B2</Data><Data Name="Path">C:\Windows\System32\lsass.exe</Data>' +
        '<Data Name="Process Name">C:\Tools\dump.exe</Data></EventData></Event>'
        $evt = [pscustomobject]@{ Id = 1121; TimeCreated = (Get-Date '2026-01-01') }
        $evt | Add-Member -MemberType ScriptMethod -Name ToXml -Value { $xml }.GetNewClosure()
        $r = ConvertFrom-AsrEvent -AsrEvent @($evt)
        $r.Action | Should -Be 'Blocked'
        $r.Rule | Should -Be 'Block credential stealing from LSASS'
        $r.Process | Should -Be 'C:\Tools\dump.exe'
    }
}

Describe 'Component versions' {
    It 'parses <Text> as <Expected>' -ForEach @(
        @{ Text = 'V1125.27.50.919'; Expected = '1125.27.50.919' }
        @{ Text = '1402'; Expected = '1402.0' }
        @{ Text = '6.0.9733.1 (beta)'; Expected = '6.0.9733.1' }
        @{ Text = '1.2.3.4.5'; Expected = '1.2.3.4' }
    ) {
        ConvertTo-ComponentVersion $Text | Should -Be ([version]$Expected)
    }

    It 'returns null for <Text>' -ForEach @(@{ Text = '' }, @{ Text = 'n/a' }, @{ Text = '99999999999.1' }) {
        ConvertTo-ComponentVersion $Text | Should -BeNullOrEmpty
    }

    It 'compares <Installed> with <Latest>: <Status>' -ForEach @(
        @{ Installed = '1402'; Latest = '1405'; Status = 'UpdateAvailable' }
        @{ Installed = '621.40'; Latest = '621.40'; Status = 'UpToDate' }
        @{ Installed = '7.10'; Latest = '7.9'; Status = 'UpToDate' }
        @{ Installed = '?'; Latest = '1.0'; Status = 'Unknown' }
    ) {
        Compare-ComponentVersion -Installed $Installed -Latest $Latest | Should -Be $Status
    }

    It 'converts the Windows NVIDIA version to the published one' {
        ConvertFrom-NvidiaDriverVersion -WindowsVersion '32.0.15.6094' | Should -Be '560.94'
        ConvertFrom-NvidiaDriverVersion -WindowsVersion '1.2' | Should -BeNullOrEmpty
    }

    It 'allows <Url>: <Allowed>' -ForEach @(
        @{ Url = 'https://www.nvidia.com/Download/API/x'; Allowed = $true }
        @{ Url = 'https://WWW.ASUS.COM/support/'; Allowed = $true }
        @{ Url = 'http://www.nvidia.com/'; Allowed = $false }
        @{ Url = 'https://www.nvidia.com.evil.example/'; Allowed = $false }
        @{ Url = 'https://evil.example/?www.nvidia.com'; Allowed = $false }
        @{ Url = 'https://www.nvidia.com@evil.example/'; Allowed = $false }
        @{ Url = 'not a url'; Allowed = $false }
    ) {
        Test-AllowedUrl -Url $Url -AllowedHosts 'www.nvidia.com', 'www.asus.com' | Should -Be $Allowed
    }
}

Describe 'Kernel driver audit' {
    It 'normalises <Path>' -ForEach @(
        @{ Path = '\SystemRoot\System32\drivers\acpi.sys'; Expected = 'C:\Windows\System32\drivers\acpi.sys' }
        @{ Path = 'System32\drivers\disk.sys'; Expected = 'C:\Windows\System32\drivers\disk.sys' }
        @{ Path = '\??\C:\Tools\x.sys'; Expected = 'C:\Tools\x.sys' }
        @{ Path = '"C:\Program Files\Y\y.sys"'; Expected = 'C:\Program Files\Y\y.sys' }
    ) {
        Resolve-DriverPath -Path $Path -WindowsDirectory 'C:\Windows' | Should -Be $Expected
    }

    It 'parses English and French pnputil output' {
        $lines = @(
            'Microsoft PnP Utility', ''
            'Published Name:     oem3.inf', 'Original Name:      rt640x64.inf', 'Provider Name:      Realtek', ''
            'Nom publié :        oem7.inf', 'Nom d''origine :     nvlddmkm.inf', 'Nom du fournisseur : NVIDIA'
        )
        $p = @(ConvertFrom-PnpUtilOutput -Lines $lines)
        $p.Count | Should -Be 2
        $p[0].Original | Should -Be 'rt640x64.inf'
        $p[1].Inf | Should -Be 'oem7.inf'
        $p[1].Provider | Should -Be 'NVIDIA'
    }

    It 'detects kernel service INF files' {
        Test-KernelDriverInf -Content "[Svc]`r`nServiceType = 1 ; SERVICE_KERNEL_DRIVER" | Should -BeTrue
        Test-KernelDriverInf -Content "[Install.Services]`r`nAddService = foo,0x2,Svc" | Should -BeTrue
        Test-KernelDriverInf -Content "[Version]`r`nClass = Printer`r`nServiceType = 16" | Should -BeFalse
    }

    It 'reports added, moved and replaced drivers and new packages' {
        $before = [pscustomobject]@{
            Hvci     = $true
            Drivers  = @(
                [pscustomobject]@{ Name = 'a'; Path = 'C:\d\a.sys'; Sha256 = 'AA' }
                [pscustomobject]@{ Name = 'b'; Path = 'C:\d\b.sys'; Sha256 = 'BB' }
                [pscustomobject]@{ Name = 'c'; Path = 'C:\d\c.sys'; Sha256 = 'CC' })
            Packages = @([pscustomobject]@{ Inf = 'oem1.inf' })
        }
        $after = [pscustomobject]@{
            Hvci     = $false
            Drivers  = @(
                [pscustomobject]@{ Name = 'a'; Path = 'C:\d\a.sys'; Sha256 = 'AA' }
                [pscustomobject]@{ Name = 'b'; Path = 'C:\other\b.sys'; Sha256 = 'BB' }
                [pscustomobject]@{ Name = 'c'; Path = 'C:\d\c.sys'; Sha256 = 'EVIL' }
                [pscustomobject]@{ Name = 'new'; Path = 'C:\d\new.sys'; Sha256 = 'NN' })
            Packages = @([pscustomobject]@{ Inf = 'oem1.inf' }, [pscustomobject]@{ Inf = 'oem2.inf' })
        }
        $d = Compare-DriverSnapshot -Before $before -After $after
        @($d.Added).Name | Should -Be 'new'
        @($d.PathChanged).Name | Should -Be 'b'
        @($d.Replaced).Name | Should -Be 'c'
        @($d.NewPackages).Inf | Should -Be 'oem2.inf'
        $d.HvciChanged | Should -BeTrue
    }

    It 'reports nothing when the snapshots match' {
        $s = [pscustomobject]@{ Hvci = $true; Drivers = @([pscustomobject]@{ Name = 'a'; Path = 'p'; Sha256 = 'AA' }); Packages = @() }
        $d = Compare-DriverSnapshot -Before $s -After $s
        ($d.Added.Count + $d.PathChanged.Count + $d.Replaced.Count + $d.NewPackages.Count) | Should -Be 0
        $d.HvciChanged | Should -BeFalse
    }
}

Describe 'Protected state folder' {
    It 'lives under ProgramData, not the user profile' {
        Get-ProtectedStateDirectory -Name 'Defender' -Root 'C:\ProgramData' | Should -Be 'C:\ProgramData\WindowsHardening\Defender'
    }

    It 'grants access to Administrators and SYSTEM only, without inheritance' {
        $dir = Join-Path $TestDrive 'state'
        New-AdminOnlyDirectory -Path $dir -Confirm:$false
        try {
            $acl = Get-Acl -LiteralPath $dir
            $acl.AreAccessRulesProtected | Should -BeTrue
            $sids = @($acl.Access | ForEach-Object { $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value } | Sort-Object -Unique)
            $sids | Should -Be @('S-1-5-18', 'S-1-5-32-544')
        } finally {
            # As owner, give the test account access back so TestDrive can be cleaned up without elevation.
            $me = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
            & icacls.exe $dir /grant "*$($me):(OI)(CI)F" | Out-Null
        }
    }
}
