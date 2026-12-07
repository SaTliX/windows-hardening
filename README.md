# windows-hardening

[![CI](https://github.com/SaTliX/windows-hardening/actions/workflows/ci.yml/badge.svg)](https://github.com/SaTliX/windows-hardening/actions/workflows/ci.yml)

PowerShell tools to harden a standalone Windows 11 PC with what Windows already
ships: Microsoft Defender Attack Surface Reduction rules, PUA blocking, cloud
protection and the vulnerable driver blocklist. They also cover two recurring
questions: *"does this installer add a kernel driver?"* and *"are my drivers and
firmware up to date?"*

Nothing is installed, nothing new runs in the background, and every change can
be undone.

> These started as personal scripts. Before publishing them I reviewed them like
> third-party code and fixed twelve issues, three of them high severity (a
> checker that failed open, replaced drivers going unnoticed, an elevated script
> trusting a user-writable file). See **[docs/design-review.md](docs/design-review.md)**.

## What is in it

| Script | Elevation | What it does |
|--------|-----------|--------------|
| [`hardening/Enable-DefenderHardening.ps1`](hardening/Enable-DefenderHardening.ps1) | Admin | Saves the current settings, enables 15 ASR rules (14 block, 1 audit), PUA blocking, cloud block level *High* and the vulnerable driver blocklist, then reads the state back from Windows and reports it, including HVCI status. |
| [`hardening/Undo-DefenderHardening.ps1`](hardening/Undo-DefenderHardening.ps1) | Admin | Validates the backup, then restores every setting exactly as it was (rules that did not exist before are removed, not just disabled). |
| [`tools/Get-AsrEvent.ps1`](tools/Get-AsrEvent.ps1) | Admin | Lists what the ASR rules actually blocked (event 1121) or would have blocked (event 1122). |
| [`tools/Test-DriverInstall.ps1`](tools/Test-DriverInstall.ps1) | User / Admin | `-Scan` looks for `.sys` files and kernel-service `.inf` files in a download (nested ZIPs included) and shows their signer. `-Snapshot` / `-Compare` around an installation report new, moved and **replaced** (SHA-256) kernel drivers, new driver packages and HVCI changes. |
| [`tools/Get-ComponentUpdate.ps1`](tools/Get-ComponentUpdate.ps1) | User | Compares the installed GPU driver, BIOS, chipset and Realtek driver versions with the vendors' latest releases and lists pending Windows updates. Downloads nothing; HTML report plus a notification. |
| [`tools/Register-ComponentUpdateTask.ps1`](tools/Register-ComponentUpdateTask.ps1) | User | Schedules the update check every four weeks, non-elevated. |
| [`tools/Install-VirusTotalMenu.ps1`](tools/Install-VirusTotalMenu.ps1) | User | Adds *Check on VirusTotal* to the right-click menu. Only the SHA-256 leaves the PC, never the file. |

All decisions (which rules, how to restore, how to compare versions or
snapshots, which URLs are allowed) live in
[`src/WindowsHardening.psm1`](src/WindowsHardening.psm1) as functions without
side effects, so they can be unit-tested. The scripts only read the system and
apply those decisions.

## ASR rules applied

| Rule | Mode |
|------|------|
| Block abuse of exploited vulnerable signed drivers | Block |
| Block credential stealing from LSASS | Block |
| Block persistence through WMI event subscription | Block |
| Block JavaScript or VBScript from launching downloaded content | Block |
| Block execution of potentially obfuscated scripts | Block |
| Block executable content from email client and webmail | Block |
| Block untrusted and unsigned processes that run from USB | Block |
| Use advanced protection against ransomware | Block |
| Block Office applications from creating child processes | Block |
| Block Office applications from creating executable content | Block |
| Block Office applications from injecting code into other processes | Block |
| Block Win32 API calls from Office macros | Block |
| Block Office communication applications from creating child processes | Block |
| Block Adobe Reader from creating child processes | Block |
| Block executables unless they meet a prevalence, age or trusted list criterion | **Audit** |

The last rule stays in audit mode because it blocks rare but legitimate
software too often; review its events with `Get-AsrEvent.ps1` before switching it
to block.

## Usage

Requires Windows 10/11 with Microsoft Defender as the active antivirus and
Windows PowerShell 5.1. **Try it on a VM first.**

```powershell
# Preview, then apply (elevated prompt)
.\hardening\Enable-DefenderHardening.ps1 -WhatIf
.\hardening\Enable-DefenderHardening.ps1

# A few weeks later: what did the rules block?
.\tools\Get-AsrEvent.ps1 -Days 30 | Format-Table -AutoSize

# Go back to the original configuration
.\hardening\Undo-DefenderHardening.ps1
```

```powershell
# Before installing something
.\tools\Test-DriverInstall.ps1 -Scan .\some-tool.zip

# Around an installation (elevated prompt)
.\tools\Test-DriverInstall.ps1 -Snapshot
#   ... install the software ...
.\tools\Test-DriverInstall.ps1 -Compare -ReportPath .\driver-report.txt
```

Exit codes: `0` success, `1` precondition not met (nothing changed), `2` some
settings could not be applied (details in the warnings).

## Design choices

- **The backup is protected.** The undo script runs elevated and applies the
  backup, so the backup is stored under `%ProgramData%` with an
  Administrators/SYSTEM-only ACL and validated before use. In `%LOCALAPPDATA%`, any
  user-level process could have rewritten it.
- **Verify, don't assume.** After applying settings, the script reads them back
  from Defender. `Get-AsrEvent.ps1` shows whether the rules actually fire.
- **Read-only tools stay read-only.** Installers are never executed to look
  inside them, and the update checker never downloads anything. It only talks
  HTTPS to an allowlist of vendor hosts and checks where redirects land.
- **No `Bypass`, no silent `Unblock-File`.** Scheduled and menu commands use
  `RemoteSigned`; the task installer asks the user to review downloaded files
  instead of removing their Mark of the Web.

## Tests

```powershell
Install-Module Pester -MinimumVersion 5.5 -Scope CurrentUser
Install-Module PSScriptAnalyzer -Scope CurrentUser
Invoke-Pester ./tests
Invoke-ScriptAnalyzer -Path . -Recurse -Settings ./PSScriptAnalyzerSettings.psd1
```

CI runs both on `windows-latest` with Windows PowerShell 5.1, plus a gitleaks
secret scan. CI tests the logic, not the system changes: the scripts that change
settings have not been run end to end on a test machine yet.

## License

[MIT](LICENSE)
