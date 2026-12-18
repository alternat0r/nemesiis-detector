<#
.SYNOPSIS
  Server-side check and patch helper for CVE-2026-142748 (NemesIIS).
  Run it ON the Windows server you own, as Administrator.

.DESCRIPTION
  Default mode is REPORT ONLY. It changes nothing.
    1. Checks if IIS and classic ASP.NET (.NET Framework) are present.
    2. Asks Windows Update if a pending update fixes CVE-2026-142748.
    3. Looks for known fix KBs already installed (hints only, sources disagree).
    4. Hunts for signs of attack in IIS logs and web folders (heuristics).
  With -Apply it installs ONLY the update(s) that list this CVE. No auto reboot
  unless you add -Reboot.

.EXAMPLE
  .\nemesiis-server-check.ps1                  # report only
  .\nemesiis-server-check.ps1 -Apply -WhatIf   # show what would be installed
  .\nemesiis-server-check.ps1 -Apply           # install the fix (asks to confirm)
  .\nemesiis-server-check.ps1 -Apply -Reboot   # install and restart if needed
  .\nemesiis-server-check.ps1 -LogDays 30 -WebRoot D:\sites
#>
[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
  [switch]$Apply,
  [switch]$Reboot,
  [int]$LogDays = 14,
  [string[]]$WebRoot = @()
)

$Cve = 'CVE-2026-142748'
# KB hints from public reports. They conflict between sources and differ per OS.
# A hit is evidence only. Confirm in the Microsoft Security Update Guide.
$KbHints = 'KB5137282','KB5137284','KB5137287','KB5137288','KB5137289','KB5137295'

function Info($m) { Write-Host "[*] $m" }
function Good($m) { Write-Host "[+] $m" -ForegroundColor Green }
function Warn($m) { Write-Host "[!] $m" -ForegroundColor Yellow }
function Bad($m)  { Write-Host "[-] $m" -ForegroundColor Red }

Info "NemesIIS server check initialized ($Cve)"
Info "Mode: $(if ($Apply) {'APPLY (installs the fix)'} else {'REPORT ONLY (no changes)'})"

$isAdmin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
           ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $isAdmin) { Bad 'Run this in an elevated (Administrator) PowerShell.'; exit 2 }

# ---- 1. Exposure -----------------------------------------------------------
Info '--- 1. Exposure'
$iis = Test-Path 'HKLM:\SOFTWARE\Microsoft\InetStp'
if ($iis) { Warn 'IIS is installed.' } else { Good 'IIS is not installed. This server is not exposed through IIS.' }

$rel = (Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorAction SilentlyContinue).Release
if ($rel) { Info ".NET Framework 4.x present (Release $rel). Affected line: 3.5 and 4.6.2 to 4.8.1." }
$sysWeb = 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\System.Web.dll'
if (Test-Path $sysWeb) { Info "System.Web.dll version: $((Get-Item $sysWeb).VersionInfo.FileVersion)" }

# ---- 2. Windows Update -----------------------------------------------------
Info '--- 2. Patch state'
$pending = @()
$wuOk = $true
try {
  $session  = New-Object -ComObject Microsoft.Update.Session
  $found    = $session.CreateUpdateSearcher().Search('IsInstalled=0 and IsHidden=0')
  foreach ($u in $found.Updates) {
    if ($u.CveIDs -contains $Cve) { $pending += $u }
  }
} catch { $wuOk = $false; Warn "Could not query Windows Update: $($_.Exception.Message)" }

$installedKb = @(Get-HotFix -ErrorAction SilentlyContinue | Where-Object { $KbHints -contains $_.HotFixID })

if ($pending.Count -gt 0) {
  $verdict = 'NOT PATCHED'
  Bad "Fix is available but NOT installed: $(($pending | ForEach-Object Title) -join '; ')"
} elseif ($installedKb.Count -gt 0) {
  $verdict = 'LIKELY PATCHED'
  Good "Known fix KB installed: $(($installedKb | ForEach-Object HotFixID) -join ', '). Confirm against the advisory."
} elseif ($wuOk) {
  $verdict = 'UNKNOWN'
  Warn 'No pending update lists this CVE and no known KB found. The update may not be approved in WSUS, or it is already superseded. Check the Microsoft advisory.'
} else { $verdict = 'UNKNOWN' }
Info "Verdict: $verdict"

# ---- 3. Hunt (heuristics, read only) ---------------------------------------
Info "--- 3. Signs of attack (last $LogDays days, heuristic)"
$cut = (Get-Date).AddDays(-$LogDays)
$sus = 0
$logDirs = @('C:\inetpub\logs\LogFiles')
foreach ($d in $logDirs) {
  if (-not (Test-Path $d)) { continue }
  Get-ChildItem $d -Recurse -Filter *.log -ErrorAction SilentlyContinue |
    Where-Object LastWriteTime -gt $cut | ForEach-Object {
      $f = $_.FullName
      Select-String -Path $f -Pattern '\S{260,}' -ErrorAction SilentlyContinue | ForEach-Object {
        # long URL padded with many dot segments
        if (([regex]::Matches($_.Line, '/\.{1,2}(?=/)')).Count -ge 10) {
          $sus++; Warn "Suspicious long dot-segment request: $f line $($_.LineNumber)"
        }
      }
    }
}
$roots = @($WebRoot)
try { Import-Module WebAdministration -ErrorAction Stop
      $roots += (Get-Website | ForEach-Object { [Environment]::ExpandEnvironmentVariables($_.physicalPath) }) } catch {}
if (Test-Path 'C:\inetpub\wwwroot') { $roots += 'C:\inetpub\wwwroot' }
foreach ($r in ($roots | Where-Object { $_ -and (Test-Path $_) } | Select-Object -Unique)) {
  Get-ChildItem $r -Recurse -Include *.aspx,*.ashx,*.asmx,*.config -File -ErrorAction SilentlyContinue |
    Where-Object { $_.LastWriteTime -gt $cut -or $_.CreationTime -gt $cut } |
    ForEach-Object { $sus++; Warn "Recently changed web file (check it is yours): $($_.FullName)" }
}
if ($sus -eq 0) { Good 'No heuristic hits. This does NOT prove the server is clean.' }

# ---- 4. Apply ---------------------------------------------------------------
if ($Apply) {
  Info '--- 4. Apply'
  if ($pending.Count -eq 0) { Warn 'Nothing to install from Windows Update for this CVE.'; }
  elseif ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, "Install: $(($pending | ForEach-Object Title) -join '; ')")) {
    $coll = New-Object -ComObject Microsoft.Update.UpdateColl
    $pending | ForEach-Object { [void]$coll.Add($_) }
    $dl = $session.CreateUpdateDownloader(); $dl.Updates = $coll; [void]$dl.Download()
    $in = $session.CreateUpdateInstaller();  $in.Updates = $coll
    $res = $in.Install()
    if ($res.ResultCode -eq 2) { Good 'Update installed.' } else { Bad "Install finished with result code $($res.ResultCode)." }
    if ($res.RebootRequired) {
      if ($Reboot) { Warn 'Restarting in 60 seconds.'; shutdown.exe /r /t 60 /c "NemesIIS patch" }
      else { Warn 'RESTART REQUIRED. The fix is not active until you restart.' }
    }
  }
}

# ---- Next steps -------------------------------------------------------------
Info '--- Next steps'
Write-Host @"
 * Restart after patching. The fix needs it.
 * Microsoft also lists a separate IIS flaw (CVE-2026-105519). Install that update too.
 * If you saw hits above, treat the server as possibly compromised and rotate the
   ASP.NET machineKey values after patching (attackers steal them).
 * Cannot patch yet? Limit public access or use a WAF rule as a short stopgap.
"@
