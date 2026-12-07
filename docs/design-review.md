# Design review

These scripts started as personal tools for my own PC: a Defender hardening
script with its undo script, a kernel-driver checker, and a monthly
component-update checker. Before publishing them I reviewed them as if they
were someone else's code. This page lists what I found and what changed.

Severity reflects the impact on the machine the scripts protect.

## Findings

| ID | Severity | Script | Finding | Fix |
|----|----------|--------|---------|-----|
| W-1 | High | Driver checker | `$ErrorActionPreference = 'SilentlyContinue'` for the whole script. Any failure (access denied on a driver file, `pnputil` error, unreadable INF) was silently skipped, so the tool **failed open**: it could report "no new driver" when it had simply not been able to look. | `Stop` everywhere. Expected failures are caught one at a time and shown in the report (for example "unreadable" as the signature status). `pnputil` exit codes are checked. |
| W-2 | High | Driver checker | The before/after comparison matched drivers on service name and image path only. A driver file **replaced in place** (same name, same path, different content) was invisible, which is exactly how a malicious update would look. | Snapshots store the SHA-256 of every driver image; `Compare-DriverSnapshot` reports added, moved **and replaced** drivers. |
| W-3 | High | Hardening, driver checker | The Defender backup and the driver baseline were written to `%LOCALAPPDATA%`, which any process running as the user can modify. The undo script then **read that file as administrator** and applied it: a non-elevated process could choose which ASR rules the elevated script would remove. | State lives in `%ProgramData%\WindowsHardening\<name>`, created with an explicit ACL (Administrators and SYSTEM only, inheritance off). The undo script also **validates** the backup (`Test-DefenderBackup`: schema, GUID format, value ranges, array lengths) before using it. |
| W-4 | Medium | Driver checker | MSI packages were inspected with `msiexec /a` (administrative install), described as "copies files without running anything". That is not guaranteed: an administrative install runs the `AdminExecuteSequence`, which can contain custom actions. | MSI files are no longer opened. The tool says it cannot look inside without running the installer and points to `-Snapshot` / `-Compare`. |
| W-5 | Medium | Driver checker | ZIP files were extracted with `Expand-Archive` with no size limit and only one level of nested archives was opened, so a driver inside a ZIP inside a ZIP inside a ZIP was missed. | `Expand-ZipChecked` refuses archives over 2 GB uncompressed and entries whose path leaves the extraction folder, and opens nested ZIPs up to three levels deep. |
| W-6 | Medium | Hardening | The script also installed a per-user right-click menu (HKCU). Because the script must run elevated, on a machine where the daily account is a standard user the menu went into the **administrator's** profile, and its helper file into the administrator's `%LOCALAPPDATA%`. | The menu moved to its own non-elevated script, `tools/Install-VirusTotalMenu.ps1`, which warns if it is run elevated. |
| W-7 | Medium | Update task | The installer ran `Unblock-File` on the script and scheduled it with `-ExecutionPolicy Bypass`. Removing the Mark of the Web silently defeats the one signal that the file came from the Internet. | The task uses `-ExecutionPolicy RemoteSigned`. The installer refuses to register while the files still carry the Mark of the Web and asks the user to review and unblock them. |
| W-8 | Medium | Hardening | The final report showed the configured ASR rules but nothing told the user whether they **fire**. A rule set to block on a machine where another antivirus is active, or with cloud protection off, gives false confidence. | `tools/Get-AsrEvent.ps1` reads Defender events 1121 (blocked) and 1122 (audited) and names the rule, file and process. The hardening script warns when MAPS is off and reports HVCI status. |
| W-9 | Low | Hardening | Each script ended with `Read-Host`, which blocks any non-interactive use (remote session, deployment tool, scheduled task). | Removed. The scripts return exit codes (`1` precondition failed, `2` some settings failed) and support `-WhatIf` / `-Confirm`. |
| W-10 | Low | Hardening | Errors inside the ASR loop were printed but the script still ended with "Done". | Failures are counted and the exit code is `2` if any setting could not be applied. The undo script keeps its backup when a restore step fails, so it can be run again. |
| W-11 | Low | Update checker | Hardware was hard-coded (motherboard model, support URLs for one board, a reminder for one game controller), and the AMD chipset version was scraped from an HTML page with a regex that breaks when the page layout changes. | Hardware is detected from SMBIOS and WMI; vendor lookups only run for vendors that are present. The chipset version comes from the board vendor's driver API instead of HTML scraping. |
| W-12 | Low | Update checker | Requests were checked against a host allowlist before sending, but `Invoke-WebRequest` follows redirects, so the answer could come from another host. | `Test-AllowedUrl` (HTTPS and exact host only) is applied to the request and to the final response URI. The HTML report has a restrictive Content Security Policy and every value is HTML-encoded. |

## What is deliberately not done

- **HVCI (memory integrity) is reported, not enabled.** Turning it on can stop
  old drivers from loading and needs a reboot; it is a decision for the owner
  of the machine, made in Windows Security.
- **The 'prevalence, age or trusted list' ASR rule stays in audit mode.** It
  blocks rare but legitimate software too often to enable blindly. Run
  `Get-AsrEvent.ps1` for a few weeks, then decide.
- **No Group Policy or Intune.** These scripts target a standalone PC. In a
  managed fleet the same ASR rules should be deployed through Intune or GPO,
  where they are centrally audited.
- **`-ExecutionPolicy RemoteSigned` in the right-click menu.** Execution policy
  is not a security boundary; it is there so the menu works on a machine whose
  policy is `Restricted`, without falling back to `Bypass`.

## How it is tested

- `tests/WindowsHardening.Tests.ps1` (Pester 5): every decision function in
  `src/WindowsHardening.psm1` - rule catalog, state mapping, backup capture and
  validation against tampered files, restore plan, ASR event parsing, version
  parsing and comparison, URL allowlist (including `user@host` and lookalike
  hosts), driver path normalisation, `pnputil` parsing in English and French,
  INF detection, snapshot comparison, and the admin-only ACL.
- Every script is parsed with the PowerShell parser, and a test fails if a
  personal path or hard-coded hardware name comes back.
- PSScriptAnalyzer with warnings treated as errors.
- **Limit:** CI exercises the logic, not the system changes. The original
  scripts were used on my own PC; the refactored scripts that change Defender
  and registry settings have not yet been run end to end on a test machine.
  Try them on a VM first, starting with `-WhatIf`.
