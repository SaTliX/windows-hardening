#Requires -Version 5.1
<#
.SYNOPSIS
    Checks whether the GPU driver, firmware and main drivers of this PC have a newer release.

.DESCRIPTION
    Reads the installed versions (NVIDIA driver, motherboard BIOS, AMD chipset
    software, Realtek network and audio drivers, pending Windows updates) and
    compares them with the latest versions published by the vendors.

    Hardware is detected, not hard-coded: the motherboard model comes from
    SMBIOS and vendor lookups only run for hardware that is present.

    It downloads and installs nothing. It only sends HTTPS requests to the
    hosts in $AllowedHosts; report links point to official support pages,
    never to executables. Writes an HTML report (HTML-encoded values) to
    %LOCALAPPDATA%\WindowsHardening\ComponentUpdate and shows a notification.

.PARAMETER ShowResults
    Prints the results in the console instead of showing a notification.

.EXAMPLE
    .\Get-ComponentUpdate.ps1 -ShowResults
#>
[CmdletBinding()]
param([switch]$ShowResults)

$ErrorActionPreference = 'Stop'
Import-Module (Join-Path $PSScriptRoot '..\src\WindowsHardening.psm1') -Force
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$DataDir = Join-Path $env:LOCALAPPDATA 'WindowsHardening\ComponentUpdate'
$ReportFile = Join-Path $DataDir 'report.html'
$LogFile = Join-Path $DataDir 'log.txt'
$AllowedHosts = @('www.nvidia.com', 'gfwsl.geforce.com', 'www.asus.com')
$Links = @{
    Nvidia  = 'https://www.nvidia.com/en-us/drivers/'
    Amd     = 'https://www.amd.com/en/support/download/drivers.html'
    Asus    = 'https://www.asus.com/support/'
    Windows = 'ms-settings:windowsupdate'
}
New-Item -ItemType Directory -Path $DataDir -Force | Out-Null

function Write-Log([string]$Message) {
    $line = '{0:yyyy-MM-dd HH:mm:ss}  {1}' -f (Get-Date), $Message
    Add-Content -LiteralPath $LogFile -Value $line -Encoding UTF8
    Write-Verbose $line
}

function Get-WebContent([string]$Url) {
    if (-not (Test-AllowedUrl -Url $Url -AllowedHosts $AllowedHosts)) { throw "Host not allowed: $Url" }
    $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 30
    # Redirects are followed by Invoke-WebRequest: check where the answer really came from.
    $finalUri = $response.BaseResponse.ResponseUri
    if ($finalUri -and -not (Test-AllowedUrl -Url $finalUri.AbsoluteUri -AllowedHosts $AllowedHosts)) { throw "Redirected to a host that is not allowed: $finalUri" }
    $response.Content
}

function Get-CheckResult([string]$Component, [string]$Installed, [string]$Latest, [string]$Link, [string]$Note) {
    $status = if ($Latest) { Compare-ComponentVersion -Installed $Installed -Latest $Latest } else { 'Unknown' }
    if (-not $Latest -and -not $Note) { $Note = 'Online check not possible' }
    [pscustomobject]@{ Component = $Component; Installed = $Installed; Latest = $Latest; Status = $status; Link = $Link; Note = $Note }
}

# ---------------------------------------------------------------- installed versions
function Get-InstalledNvidiaDriver {
    $gpu = Get-CimInstance -ClassName Win32_VideoController | Where-Object { $_.Name -match 'NVIDIA' } | Select-Object -First 1
    if (-not $gpu) { return $null }
    [pscustomobject]@{ Name = $gpu.Name; Version = (ConvertFrom-NvidiaDriverVersion -WindowsVersion $gpu.DriverVersion) }
}

function Get-InstalledAmdChipset {
    $keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    $app = Get-ItemProperty $keys -ErrorAction SilentlyContinue |
        Where-Object { $_.PSObject.Properties['DisplayName'] -and $_.DisplayName -match '^AMD Chipset Software' } |
        Select-Object -First 1
    if ($app) { $app.DisplayVersion }
}

function Get-InstalledDriverVersion([string]$Pattern, [string]$Class) {
    Get-CimInstance -ClassName Win32_PnPSignedDriver |
        Where-Object { $_.DeviceName -match $Pattern -and $_.DeviceClass -eq $Class } |
        Select-Object -First 1 -ExpandProperty DriverVersion
}

function Get-PendingWindowsUpdate {
    $searcher = (New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()
    $result = $searcher.Search("IsInstalled=0 and IsHidden=0 and Type='Software'")
    , @(foreach ($u in $result.Updates) { if (-not $u.BrowseOnly) { $u.Title } })
}

# ---------------------------------------------------------------- latest published versions
function Get-LatestNvidiaDriver([string]$GpuName) {
    if ($GpuName -notmatch 'RTX\s*(\d)0\d\d') { throw "NVIDIA model not handled: $GpuName" }
    $series = "RTX $($Matches[1])0 Series"
    $all = [xml](Get-WebContent 'https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=2&ParentID=1')
    $serie = $all.LookupValueSearch.LookupValues.LookupValue |
        Where-Object { $_.Name -match $series -and $_.Name -notmatch 'Notebook' } | Select-Object -First 1
    if (-not $serie) { throw "Series $series not found at NVIDIA" }

    $normalize = { param($t) ($t -replace 'NVIDIA', '' -replace '\s', '').ToLowerInvariant() }
    $products = [xml](Get-WebContent "https://www.nvidia.com/Download/API/lookupValueSearch.aspx?TypeID=3&ParentID=$($serie.Value)")
    $product = $products.LookupValueSearch.LookupValues.LookupValue |
        Where-Object { (& $normalize $_.Name) -eq (& $normalize $GpuName) } | Select-Object -First 1
    if (-not $product) { throw "$GpuName not found in $($serie.Name)" }

    foreach ($os in 135, 57) {
        # Windows 11, then Windows 10 64-bit; Game Ready WHQL DCH driver
        $url = 'https://gfwsl.geforce.com/services_toolkit/services/com/nvidia/services/AjaxDriverService.php' +
        "?func=DriverManualLookup&psid=$($serie.Value)&pfid=$($product.Value)&osID=$os" +
        '&languageCode=1033&isWHQL=1&dch=1&upCRD=0&sort1=0&numberOfResults=1'
        $json = Get-WebContent $url | ConvertFrom-Json
        if ($json.Success -eq '1' -and $json.IDS) { return [uri]::UnescapeDataString($json.IDS[0].downloadInfo.Version) }
    }
    throw 'No driver in the NVIDIA response'
}

function Get-AsusFileList([string]$Function, [string]$Model) {
    foreach ($name in [uri]::EscapeDataString($Model), ($Model.Trim() -replace '\s+', '-')) {
        $url = "https://www.asus.com/support/api/product.asmx/$($Function)?website=global&model=$name&cpu=&pdhashedid="
        if ($Function -eq 'GetPDDrivers') { $url += '&osid=52' }   # 52 = Windows 11 64-bit
        try {
            $json = Get-WebContent $url | ConvertFrom-Json
            if ($json.Status -eq 'SUCCESS' -and $json.Result -and $json.Result.Obj) { return $json.Result.Obj }
        } catch { Write-Log "ASUS $Function ($name): $($_.Exception.Message)" }
    }
    throw "Unexpected ASUS response ($Function)"
}

function Get-LatestAsusFile([object[]]$Categories, [string]$CategoryPattern, [string]$TitlePattern) {
    $files = @($Categories | Where-Object { $_.Name -match $CategoryPattern } | ForEach-Object { $_.Files }) |
        Where-Object { $_.Title -match $TitlePattern -and $_.Title -notmatch 'beta' }
    if (-not $files) { return $null }
    ($files | Sort-Object { ConvertTo-ComponentVersion $_.Version } -Descending | Select-Object -First 1).Version -replace '^[Vv]', ''
}

# ---------------------------------------------------------------- checks
Write-Log '--- Check started ---'
$results = New-Object System.Collections.Generic.List[object]
$board = Get-CimInstance -ClassName Win32_BaseBoard
$bios = Get-CimInstance -ClassName Win32_BIOS

$nv = $null
try {
    $nv = Get-InstalledNvidiaDriver
    if ($nv) { $results.Add((Get-CheckResult "NVIDIA driver ($($nv.Name))" $nv.Version (Get-LatestNvidiaDriver $nv.Name) $Links.Nvidia '')) }
} catch {
    Write-Log "NVIDIA: $($_.Exception.Message)"
    $results.Add((Get-CheckResult 'NVIDIA driver' $(if ($nv) { $nv.Version } else { '?' }) $null $Links.Nvidia ''))
}

$asusCategories = $null
if ($board.Manufacturer -match 'ASUS') {
    $model = $board.Product.Trim()
    try {
        $biosLatest = Get-LatestAsusFile (Get-AsusFileList 'GetPDBIOS' $model) '.' '.'
        $results.Add((Get-CheckResult "BIOS ($model)" $bios.SMBIOSBIOSVersion $biosLatest $Links.Asus 'Never cut power during a BIOS update; re-enable memory profiles afterwards.'))
    } catch {
        Write-Log "ASUS BIOS: $($_.Exception.Message)"
        $results.Add((Get-CheckResult "BIOS ($model)" $bios.SMBIOSBIOSVersion $null $Links.Asus ''))
    }
    try { $asusCategories = Get-AsusFileList 'GetPDDrivers' $model } catch { Write-Log "ASUS drivers: $($_.Exception.Message)" }
} else {
    $results.Add([pscustomobject]@{ Component = "BIOS ($($board.Manufacturer) $($board.Product))"; Installed = $bios.SMBIOSBIOSVersion; Latest = $null; Status = 'Manual'; Link = ''; Note = 'Vendor not supported: check the motherboard vendor support page.' })
}

# AMD chipset: the board vendor's list is used instead of scraping amd.com, whose page layout changes.
$chipset = Get-InstalledAmdChipset
if ($chipset) {
    $latest = if ($asusCategories) { Get-LatestAsusFile $asusCategories 'Chipset' 'AMD' }
    $results.Add((Get-CheckResult 'AMD chipset software' $chipset $latest $Links.Amd ''))
}

foreach ($d in @(
        @{ Name = 'Realtek network driver'; Pattern = 'Realtek.*(GbE|Ethernet)'; Class = 'NET'; Category = 'LAN' }
        @{ Name = 'Realtek audio driver'; Pattern = 'Realtek.*Audio'; Class = 'MEDIA'; Category = 'Audio' })) {
    try {
        $installed = Get-InstalledDriverVersion $d.Pattern $d.Class
        if (-not $installed) { continue }
        $latest = if ($asusCategories) { Get-LatestAsusFile $asusCategories $d.Category 'Realtek' }
        $results.Add((Get-CheckResult $d.Name $installed $latest $Links.Asus ''))
    } catch { Write-Log "$($d.Name): $($_.Exception.Message)" }
}

try {
    $pending = Get-PendingWindowsUpdate
    $results.Add([pscustomobject]@{
            Component = 'Windows Update'; Installed = '-'
            Latest    = $(if ($pending.Count) { "$($pending.Count) pending" } else { 'Nothing pending' })
            Status    = $(if ($pending.Count) { 'UpdateAvailable' } else { 'UpToDate' })
            Link      = $Links.Windows; Note = ($pending -join ' | ')
        })
} catch { Write-Log "Windows Update: $($_.Exception.Message)" }

# ---------------------------------------------------------------- HTML report
function ConvertTo-HtmlText([object]$Text) { [System.Net.WebUtility]::HtmlEncode([string]$Text) }
$labels = @{
    UpdateAvailable = @('Update available', '#c0392b'); UpToDate = @('Up to date', '#1e8449')
    Unknown = @('To check', '#b9770e'); Manual = @('Manual', '#566573')
}
$rows = foreach ($r in $results) {
    $label = $labels[$r.Status]
    $link = if ($r.Link) { "<a href=""$(ConvertTo-HtmlText $r.Link)"">Official page</a>" } else { '' }
    "<tr><td>$(ConvertTo-HtmlText $r.Component)</td><td>$(ConvertTo-HtmlText $r.Installed)</td><td>$(ConvertTo-HtmlText $r.Latest)</td>" +
    "<td style=""color:$($label[1]);font-weight:600"">$($label[0])</td><td>$link</td><td class=""note"">$(ConvertTo-HtmlText $r.Note)</td></tr>"
}
@"
<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>Component updates</title>
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<style>
 body{font-family:Segoe UI,Arial,sans-serif;background:#1b1b1f;color:#e8e8ea;margin:32px}
 h1{font-size:22px;margin:0 0 4px} p{color:#a0a0a8;margin:0 0 20px}
 table{border-collapse:collapse;width:100%;max-width:1100px}
 th,td{padding:10px 12px;border-bottom:1px solid #33333a;text-align:left;vertical-align:top}
 th{color:#a0a0a8;font-weight:600} a{color:#5dade2} .note{color:#a0a0a8;font-size:13px}
</style></head><body>
<h1>Component updates</h1>
<p>Checked on $(Get-Date -Format 'yyyy-MM-dd HH:mm'). Nothing was downloaded: get updates from the official pages only.</p>
<table><tr><th>Component</th><th>Installed</th><th>Latest</th><th>Status</th><th>Link</th><th>Note</th></tr>
$($rows -join "`n")
</table></body></html>
"@ | Set-Content -LiteralPath $ReportFile -Encoding UTF8

# ---------------------------------------------------------------- summary
$updates = @($results | Where-Object Status -EQ 'UpdateAvailable')
$unknown = @($results | Where-Object Status -EQ 'Unknown')
if ($updates.Count) {
    $title = "$($updates.Count) update(s) available"; $text = ($updates.Component -join ', ')
} elseif ($unknown.Count) {
    $title = 'Up to date, some items to check'; $text = 'Not checked automatically: ' + ($unknown.Component -join ', ')
} else {
    $title = 'All components are up to date'; $text = 'Nothing to do.'
}
Write-Log "$title - $text"

if ($ShowResults) {
    $results | Format-Table Component, Installed, Latest, Status -AutoSize | Out-String | Write-Host
    Write-Host "Report: $ReportFile"
    return
}

try {
    [Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] | Out-Null
    [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime] | Out-Null
    $xml = New-Object Windows.Data.Xml.Dom.XmlDocument
    $xml.LoadXml(@"
<toast activationType="protocol" launch="$(ConvertTo-HtmlText ([uri]$ReportFile).AbsoluteUri)">
  <visual><binding template="ToastGeneric">
    <text>$(ConvertTo-HtmlText $title)</text><text>$(ConvertTo-HtmlText $text)</text><text>Click to open the report.</text>
  </binding></visual>
</toast>
"@)
    $appId = '{1AC14E77-02E7-4E5D-B744-2EB1AE5198B7}\WindowsPowerShell\v1.0\powershell.exe'
    [Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier($appId).Show((New-Object Windows.UI.Notifications.ToastNotification $xml))
} catch {
    Write-Log "Notification failed: $($_.Exception.Message)"
    Start-Process $ReportFile
}
Write-Log '--- Done ---'
