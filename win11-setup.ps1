# WIN11 lab setup: static IP, auditing, Sysmon, Wazuh agent, then domain join.
# Run in an elevated PowerShell:  irm http://192.168.182.1:8000/win11-setup.ps1 | iex
$ErrorActionPreference = 'Stop'
$Mac = '192.168.182.1'; $DC = '192.168.182.10'; $IP = '192.168.182.20'; $GW = '192.168.182.2'
$WazuhVer = '4.14.1'

Write-Host '==> Local audit policy (the domain GPO will enforce the same later)' -ForegroundColor Cyan
$subs = 'Credential Validation','Kerberos Authentication Service','Kerberos Service Ticket Operations',
        'Logon','Logoff','Account Lockout','Special Logon','User Account Management',
        'Security Group Management','Process Creation','Audit Policy Change','File Share','Removable Storage'
foreach ($s in $subs) { auditpol /set /subcategory:"$s" /success:enable /failure:enable | Out-Null }
$k = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Audit'
New-Item $k -Force | Out-Null
Set-ItemProperty $k ProcessCreationIncludeCmdLine_Enabled 1
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'
New-Item $k -Force | Out-Null; Set-ItemProperty $k EnableScriptBlockLogging 1
$k = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ModuleLogging'
New-Item $k -Force | Out-Null; Set-ItemProperty $k EnableModuleLogging 1
New-Item "$k\ModuleNames" -Force | Out-Null; Set-ItemProperty "$k\ModuleNames" '*' '*'

Write-Host '==> Sysmon (ARM64) with SwiftOnSecurity config' -ForegroundColor Cyan
$t = "$env:TEMP\lab"; New-Item $t -ItemType Directory -Force | Out-Null
if (Get-Service Sysmon64a -ErrorAction SilentlyContinue) { Write-Host '   already installed' } else {
Invoke-WebRequest https://download.sysinternals.com/files/Sysmon.zip -OutFile "$t\Sysmon.zip"
Expand-Archive "$t\Sysmon.zip" -DestinationPath $t -Force
Invoke-WebRequest https://raw.githubusercontent.com/SwiftOnSecurity/sysmon-config/master/sysmonconfig-export.xml -OutFile "$t\sysmon.xml"
& "$t\sysmon64a.exe" -accepteula -i "$t\sysmon.xml" }

Write-Host "==> Wazuh agent $WazuhVer -> manager $Mac" -ForegroundColor Cyan
if (Get-Service WazuhSvc -ErrorAction SilentlyContinue) { Write-Host '   already installed' } else {
$major = $WazuhVer.Split('.')[0]
Invoke-WebRequest "https://packages.wazuh.com/$major.x/windows/wazuh-agent-$WazuhVer-1.msi" -OutFile "$t\wazuh-agent.msi"
Start-Process msiexec.exe -Wait -ArgumentList "/i `"$t\wazuh-agent.msi`" /q WAZUH_MANAGER=$Mac WAZUH_AGENT_NAME=WIN11"
$conf = 'C:\Program Files (x86)\ossec-agent\ossec.conf'
$extra = @'
<ossec_config>
  <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
  <localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>
</ossec_config>
'@
Add-Content $conf $extra
Start-Service WazuhSvc }

if (-not (Test-Connection $DC -Count 1 -Quiet)) {
  Write-Host 'DC1 (192.168.182.10) is not up yet. Auditing, Sysmon and Wazuh are done; run this script again after DC1 setup to join the domain.' -ForegroundColor Yellow
  return
}
Write-Host '==> Static IP and DNS -> DC1' -ForegroundColor Cyan
$nic = Get-NetAdapter | Where-Object Status -eq 'Up' | Select-Object -First 1
if (-not (Get-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IP -ErrorAction SilentlyContinue)) {
  Remove-NetIPAddress -InterfaceIndex $nic.ifIndex -AddressFamily IPv4 -Confirm:$false -ErrorAction SilentlyContinue
  Remove-NetRoute -InterfaceIndex $nic.ifIndex -DestinationPrefix 0.0.0.0/0 -Confirm:$false -ErrorAction SilentlyContinue
  New-NetIPAddress -InterfaceIndex $nic.ifIndex -IPAddress $IP -PrefixLength 24 -DefaultGateway $GW | Out-Null
}
Set-DnsClientServerAddress -InterfaceIndex $nic.ifIndex -ServerAddresses $DC
Clear-DnsClientCache
$ok = $false
foreach ($i in 1..15) {
  try { $r = Resolve-DnsName -Name '_ldap._tcp.dc._msdcs.lab.local' -Type SRV -Server $DC -DnsOnly -ErrorAction Stop; if ($r) { $ok = $true; break } }
  catch { Write-Host "   waiting for DNS ($i): $($_.Exception.Message)" }
  Start-Sleep 3
}
if (-not $ok) { throw 'Cannot resolve the domain controller via DC1 DNS (192.168.182.10).' }
Write-Host '   DC1 domain DNS answers' -ForegroundColor Green

Write-Host '==> Join LAB.LOCAL (enter LAB\administrator and the domain password you chose on DC1)' -ForegroundColor Yellow
Add-Computer -DomainName lab.local -Credential (Get-Credential 'LAB\administrator') -Restart
