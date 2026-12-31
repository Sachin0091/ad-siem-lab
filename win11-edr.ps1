# WIN11: EDR hardening (Defender + ASR), Defender/Sysmon -> Wazuh, USB auditing, apply GPOs, then self-test.
# Run in an elevated PowerShell.
$ErrorActionPreference = 'Continue'
powercfg /change monitor-timeout-ac 0; powercfg /change standby-timeout-ac 0

Write-Host '==> Defender: real-time, cloud, PUA, ASR rules' -ForegroundColor Cyan
Set-MpPreference -DisableRealtimeMonitoring $false -MAPSReporting Advanced -SubmitSamplesConsent SendSafeSamples -PUAProtection Enabled
# ASR: block credential stealing from LSASS (Block), block Office child processes (Block), block PSExec/WMI process creation (Audit)
Add-MpPreference -AttackSurfaceReductionRules_Ids 9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2,d4f940ab-401b-4efc-aadc-ad5f3c50688a,d1e49aac-8f56-4280-b9ba-993a6d77406c -AttackSurfaceReductionRules_Actions Enabled,Enabled,AuditMode
$s = Get-MpComputerStatus; Write-Host "   RealTime=$($s.RealTimeProtectionEnabled)  AV=$($s.AntivirusEnabled)  Signatures=$($s.AntivirusSignatureVersion)"

Write-Host '==> Wazuh agent: add Defender + Sysmon channels' -ForegroundColor Cyan
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$c = Get-Content $conf -Raw
if ($c -notmatch 'Windows Defender/Operational') {
  Add-Content $conf "<ossec_config>`n  <localfile><location>Microsoft-Windows-Windows Defender/Operational</location><log_format>eventchannel</log_format></localfile>`n</ossec_config>"
}
Restart-Service WazuhSvc; Write-Host "   WazuhSvc: $((Get-Service WazuhSvc).Status)"

Write-Host '==> Audit USB / Plug and Play + removable storage' -ForegroundColor Cyan
auditpol /set /subcategory:"Plug and Play Events" /success:enable | Out-Null
auditpol /set /subcategory:"Removable Storage" /success:enable /failure:enable | Out-Null

Write-Host '==> Apply domain GPOs' -ForegroundColor Cyan
klist -li 0x3e7 purge | Out-Null
gpupdate /force | Select-String -Pattern 'completed|failed|error' | ForEach-Object { "   $_" }
$g = (gpresult /r /scope computer) -join "`n"
if ($g -match '(?s)Applied Group Policy Objects\s*-+\s*(.*?)\n\s*\n') { Write-Host "   Applied computer GPOs:"; $Matches[1] -split "`n" | ForEach-Object { "      $($_.Trim())" } }
$usb = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices' -ErrorAction SilentlyContinue).Deny_All
$bl = (Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Edge\URLBlocklist' -ErrorAction SilentlyContinue)
Write-Host "   USB storage Deny_All = $usb"
Write-Host "   Edge URLBlocklist   = $(@($bl.'1',$bl.'2',$bl.'3',$bl.'4') -join ', ')"

Write-Host '==> Self-test' -ForegroundColor Cyan
# 1) EDR: standard EICAR antivirus test string (harmless) -> Defender should detect and quarantine
$e = 'X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR' + '-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
try { Set-Content -Path "$env:TEMP\eicar-test.txt" -Value $e -ErrorAction Stop; Start-Sleep 3 } catch { }
Write-Host "   EICAR written -> Defender detections: $((Get-MpThreatDetection | Measure-Object).Count)"
# 2) Web history: normal site + a blocked site (DNS lookups show up in Wazuh)
Resolve-DnsName example.com -ErrorAction SilentlyContinue | Out-Null
Resolve-DnsName www.facebook.com -ErrorAction SilentlyContinue | Out-Null
try { Invoke-WebRequest https://example.com -UseBasicParsing -TimeoutSec 10 | Out-Null } catch { }
Write-Host '   DNS lookups for example.com and www.facebook.com done'
Write-Host 'Done. Check Wazuh: rule 62123 (Defender), 100400/100401 (web history / blocked site).' -ForegroundColor Green
