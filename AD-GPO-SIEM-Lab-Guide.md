# AD + GPO + SIEM Home Lab (Apple M2, 8 GB RAM, VMware Fusion)

## Host used
| Item | Value | What it means |
|---|---|---|
| CPU | Apple M2 (arm64) | Only **ARM** guest OSes run well. x86 Windows Server ISOs will not boot. |
| RAM | **8 GB** | The real limit. The DC, client, Kali and SIEM cannot all run at once. |
| VMware NAT (vmnet8) | `192.168.182.0/24`, gateway `.2`, Mac host `.1`, DHCP `.128-.254` | Static IPs below are outside the DHCP range. Change them to match your own network. |

## Lab design
```
            Mac (192.168.182.1)  ── Docker: Wazuh SIEM (dashboard https://localhost)
                    │  vmnet8 NAT 192.168.182.0/24
   ┌────────────────┼──────────────────────┐
 DC1  (Debian ARM, Samba AD DC)     WIN11 (domain member)      KALI (attacker)
 192.168.182.10  1 GB, no GUI       192.168.182.20  3 GB        192.168.182.30  2 GB
 domain: LAB.LOCAL / LAB            RSAT+GPMC, Sysmon, agent    only on during attacks
```

**Why Samba instead of Windows Server?** Windows Server has no generally available ARM64 ISO for VMware Fusion, and a real Windows DC needs 2–4 GB you don't have. Samba 4 is a genuine AD Domain Controller: Windows joins it, Kerberos/LDAP work, and **you manage GPOs with the normal Microsoft GPMC console** from the Windows 11 machine. That is exactly the skill you want to practise.

**RAM budget (running at once):** macOS ~2.5 GB + DC 1 GB + WIN11 3 GB + SIEM ~2 GB ≈ 8.5 GB. Tight → run Kali *instead of* the SIEM-heavy steps, or shut Win11 down while attacking from Kali only when you don't need the client. Close browsers/apps on the Mac.

---

## Phase 1 — Domain Controller (Samba AD DC on Debian ARM)

Inside the DC VM, as root:

```bash
# 1. Static IP (Debian, ifupdown). Check interface name with: ip a
cat >/etc/network/interfaces <<'EOF'
auto lo
iface lo inet loopback
auto ens160
iface ens160 inet static
  address 192.168.182.10/24
  gateway 192.168.182.2
EOF

hostnamectl set-hostname dc1
echo "192.168.182.10 dc1.lab.local dc1" >> /etc/hosts
systemctl restart networking

# 2. Packages
apt update && apt install -y samba winbind krb5-user smbclient ldb-tools dnsutils chrony
#   (Kerberos prompt: realm LAB.LOCAL, servers dc1.lab.local)

# 3. Stop the non-AD services
systemctl disable --now smbd nmbd winbind 2>/dev/null
systemctl unmask samba-ad-dc
mv /etc/samba/smb.conf /etc/samba/smb.conf.orig

# 4. Create the domain (choose your own strong admin password)
samba-tool domain provision --use-rfc2307 \
  --realm=LAB.LOCAL --domain=LAB --server-role=dc \
  --dns-backend=SAMBA_INTERNAL --adminpass='<YourStrongPassword>'

# 5. Kerberos + DNS
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf
sed -i 's/^\s*dns forwarder.*/\tdns forwarder = 192.168.182.2/' /etc/samba/smb.conf
grep -q "dns forwarder" /etc/samba/smb.conf || sed -i '/\[global\]/a \\tdns forwarder = 192.168.182.2' /etc/samba/smb.conf
printf "search lab.local\nnameserver 127.0.0.1\n" > /etc/resolv.conf

systemctl enable --now samba-ad-dc

# 6. Verify
host -t SRV _ldap._tcp.lab.local
kinit administrator && klist
samba-tool domain level show
```

Create practice users/groups/OUs:
```bash
samba-tool ou create "OU=LabUsers,DC=lab,DC=local"
samba-tool ou create "OU=LabComputers,DC=lab,DC=local"
samba-tool user create alice '<Pass1>' --userou=OU=LabUsers
samba-tool user create bob   '<Pass2>' --userou=OU=LabUsers
samba-tool group add HelpDesk && samba-tool group addmembers HelpDesk alice
```

## Phase 2 — Join Windows 11 ARM to the domain

1. Windows must be **Pro/Enterprise/Education** (Home can't join a domain): `winver` / Settings → System → About.
2. Set static IP 192.168.182.20 / 255.255.255.0, gateway 192.168.182.2, **DNS 192.168.182.10 only**.
3. Test: `nslookup lab.local` and `ping dc1.lab.local`.
4. Join: `Add-Computer -DomainName lab.local -Credential LAB\administrator -Restart` (PowerShell as admin).
5. Log in as `LAB\administrator`.
6. Install management tools (Settings → System → Optional features → *View features* → search **RSAT**): install
   *Group Policy Management Tools* and *Active Directory Domain Services and LDS Tools*.
   PowerShell alternative:
   ```powershell
   Get-WindowsCapability -Online -Name RSAT* | Where Name -match 'GroupPolicy|ActiveDirectory.DS' | Add-WindowsCapability -Online
   ```
   (If RSAT doesn't show on your ARM build, update Windows fully first; as a fallback you can still manage users with `samba-tool` and GPOs via `samba-tool gpo`.)
7. Move the computer into `LabComputers` OU in *Active Directory Users and Computers* (`dsa.msc`).

## Phase 3 — GPO practice (open `gpmc.msc`)

Do each one: create GPO → link to an OU → on the client run `gpupdate /force` → confirm with `gpresult /r` (or `gpresult /h report.html`).

| # | Exercise | Path in GPO editor | Verify |
|---|---|---|---|
| 1 | Password & lockout policy | Edit **Default Domain Policy** → Computer › Policies › Windows Settings › Security Settings › Account Policies | `net accounts /domain`, fail logins 5× as bob |
| 2 | Desktop wallpaper / block Control Panel for LabUsers | User › Admin Templates › Desktop / Control Panel | log in as alice |
| 3 | Map a drive | User › Preferences › Windows Settings › Drive Maps (share: create `[shared]` in smb.conf on DC) | `net use` |
| 4 | Restrict USB storage | Computer › Admin Templates › System › Removable Storage Access | |
| 5 | Add HelpDesk to local Administrators | Computer › Preferences › Control Panel Settings › Local Users and Groups | `net localgroup administrators` |
| 6 | Software restriction / AppLocker-style block of `cmd.exe` for users | User › Admin Templates › System › "Prevent access to the command prompt" | |
| 7 | Security filtering & WMI filter | GPO › Scope tab › remove *Authenticated Users*, add a group | `gpresult` shows "denied" |
| 8 | Enforced vs Block Inheritance precedence | Right-click OU / GPO link | Conflicting wallpaper GPOs |
| 9 | Logon script | User › Policies › Windows Settings › Scripts (Logon) | |
| 10 | **Audit policy (needed for SIEM)** — see below | | `auditpol /get /category:*` |

### GPO "Lab-Auditing" (link at domain root) — feeds the SIEM
Computer › Policies › Windows Settings › Security Settings › **Advanced Audit Policy Configuration**:
- Account Logon: Credential Validation, Kerberos Auth Service, Kerberos Service Ticket Ops → Success+Failure
- Logon/Logoff: Logon, Logoff, Account Lockout, Special Logon → Success+Failure
- Account Management: User/Security Group Management → Success+Failure
- Detailed Tracking: Process Creation → Success
- Policy Change: Audit Policy Change → Success
- Object Access: File Share, Removable Storage → Success+Failure

Plus: Admin Templates › System › Audit Process Creation → **Include command line in process creation events = Enabled**;
Admin Templates › Windows Components › Windows PowerShell → **Module Logging** and **Script Block Logging = Enabled**;
Security Options → "Audit: Force audit policy subcategory settings… to override category settings" = Enabled.

Also install **Sysmon** on Win11 (Sysinternals ships an ARM64 binary, `Sysmon64a.exe`) with a community config (e.g. SwiftOnSecurity sysmon-config):
```powershell
.\Sysmon64a.exe -accepteula -i sysmonconfig-export.xml
```

## Phase 4 — SIEM on the Mac (Wazuh in Docker)

Wazuh = free SIEM/XDR with built-in Windows/Sysmon rules, MITRE ATT&CK mapping, and a dashboard.

1. Docker Desktop → Settings → Resources → Memory **~3 GB**.
2. On the Mac:
   ```bash
   git clone https://github.com/wazuh/wazuh-docker.git -b v4.14.1   # use latest 4.x tag from the repo's Releases page
   cd wazuh-docker/single-node
   docker compose -f generate-indexer-certs.yml run --rm generator
   docker compose up -d
   ```
   Wait 2–3 min → open **https://localhost** (accept the self-signed cert). Default login is in the repo README — **change it** afterwards.
   If the indexer exits, lower its heap: in `docker-compose.yml` set `OPENSEARCH_JAVA_OPTS=-Xms768m -Xmx768m`.
3. Agent on Win11 (manager IP = the Mac's vmnet8 address **192.168.182.1**), PowerShell as admin:
   ```powershell
   Invoke-WebRequest -Uri https://packages.wazuh.com/4.x/windows/wazuh-agent-4.14.1-1.msi -OutFile $env:TEMP\wazuh-agent.msi
   msiexec.exe /i $env:TEMP\wazuh-agent.msi /q WAZUH_MANAGER="192.168.182.1" WAZUH_AGENT_NAME="WIN11"
   NET START WazuhSvc
   ```
   (x64 agent runs fine under Windows 11 ARM emulation.) Match the agent version to your manager version.
4. Add Sysmon + PowerShell channels to the agent: edit `C:\Program Files (x86)\ossec-agent\ossec.conf`, add:
   ```xml
   <localfile><location>Microsoft-Windows-Sysmon/Operational</location><log_format>eventchannel</log_format></localfile>
   <localfile><location>Microsoft-Windows-PowerShell/Operational</location><log_format>eventchannel</log_format></localfile>
   ```
   then `Restart-Service WazuhSvc`.
5. Agent on the DC (Linux): install `wazuh-agent` arm64 .deb with `WAZUH_MANAGER=192.168.182.1`, then add `/var/log/samba/*.log` and `/var/log/auth.log` as `<localfile>` entries. Turn on Samba auth auditing in `smb.conf` `[global]`:
   ```
   log level = 1 auth_audit:3 auth_json_audit:3
   ```
   (Windows security events for *domain* logons are on the DC in Samba's JSON audit log, not in a Windows Security log — good thing to learn.)

*Lighter / alternative:* Elastic + Kibana (arm64 images, set ES heap to 1 GB) with Winlogbeat. Splunk Free works but its Docker image is x86-only → slow on M2.

## Phase 5 — Generate attacks, then detect them

**Only inside this lab network, against your own VMs.** Power Win11 down while Kali runs if RAM is short (DC + Kali + SIEM fits).

| Activity (from Kali / Win11) | What to look for in Wazuh |
|---|---|
| 10 wrong passwords for `bob` (RDP/SMB, e.g. `crackmapexec smb 192.168.182.20 -u bob -p wordlist.txt`) | 4625 failures, 4740 lockout → brute-force rule |
| `nmap -sV 192.168.182.10,20` | firewall/network events, many connections |
| Enumerate AD: `ldapsearch`, `enum4linux-ng 192.168.182.10` | Samba audit log entries |
| Kerberoasting (`impacket-GetUserSPNs`) after giving a user an SPN | Kerberos service-ticket events (RC4 requests) |
| On Win11: `whoami /all`, `net group "Domain Admins" /domain`, encoded PowerShell | Sysmon Event 1, 4688 with command line, PS 4104 |
| Add a user to Domain Admins | 4728/4732 group-membership change |
| Change a GPO | 5136 / GPO version change |

Build a habit: **attack → find it in the dashboard → write down the Event ID / rule → tweak a GPO to prevent or log it better → repeat.**

## Snapshots (do this!)
Take a VMware snapshot after: DC built · client joined · auditing GPO applied · agents enrolled. Roll back after destructive tests.

## Troubleshooting quick list
- Join fails → client DNS must point **only** to 192.168.182.10; check `nslookup _ldap._tcp.dc._msdcs.lab.local`.
- Time skew > 5 min breaks Kerberos → `chrony` on DC, `w32tm /resync` on client.
- GPO not applying → `gpresult /h r.html`, check OU link & security filtering; Samba sysvol ACLs: `samba-tool ntacl sysvolreset`.
- Agent not showing → Mac firewall must allow Docker ports 1514/1515; test `Test-NetConnection 192.168.182.1 -Port 1514`.
- Mac out of memory → shrink Win11 VM to 3 GB, DC to 1 GB, close Docker when not using SIEM.
