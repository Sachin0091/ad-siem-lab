#!/bin/bash
# Create lab GPOs on Samba DC1 (run as root on DC1). Asks for the domain administrator password once.
export PATH=$PATH:/usr/sbin:/sbin
set -euo pipefail
BASE="DC=lab,DC=local"
SAM=/var/lib/samba/private/sam.ldb
SYSVOL=/var/lib/samba/sysvol/lab.local/Policies

read -rsp "Domain administrator password (typed once, not shown): " PASSWD </dev/tty; echo
export PASSWD
samba-tool user show administrator -U administrator -H ldap://127.0.0.1 >/dev/null 2>&1 || { echo "Wrong password, run again."; exit 1; }
echo "   password OK"

guid_of() { samba-tool gpo listall -U administrator 2>/dev/null | awk -v n="$1" '/^GPO/{g=$3} /display name/{sub(/.*: /,""); if($0==n) print g}' | head -1; }
create_gpo() { local g; g=$(guid_of "$1"); [ -n "$g" ] || { samba-tool gpo create "$1" -U administrator >/dev/null; g=$(guid_of "$1"); }; [ -n "$g" ] || { echo "GPO $1 could not be created" >&2; exit 1; }; echo "$g"; }

echo "==> Domain password and lockout policy (5 bad tries -> 15 min lockout)"
samba-tool domain passwordsettings set --account-lockout-threshold=5 --account-lockout-duration=15 --reset-account-lockout-after=15 >/dev/null
samba-tool domain passwordsettings show | grep -iE "lockout|length|complexity"

echo "==> OUs"
samba-tool ou list | grep -q LabUsers || samba-tool ou create "OU=LabUsers,$BASE"
samba-tool ou list | grep -q LabComputers || samba-tool ou create "OU=LabComputers,$BASE"

echo "==> GPO Lab-Auditing (linked to domain): PowerShell logging, command-line auditing, advanced audit policy"
G=$(create_gpo "Lab-Auditing"); echo "   $G"
cat > /tmp/aud.json <<'EOF'
[
 {"keyname":"Software\\Policies\\Microsoft\\Windows\\PowerShell\\ScriptBlockLogging","valuename":"EnableScriptBlockLogging","class":"MACHINE","type":"REG_DWORD","data":1},
 {"keyname":"Software\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging","valuename":"EnableModuleLogging","class":"MACHINE","type":"REG_DWORD","data":1},
 {"keyname":"Software\\Policies\\Microsoft\\Windows\\PowerShell\\ModuleLogging\\ModuleNames","valuename":"*","class":"MACHINE","type":"REG_SZ","data":"*"},
 {"keyname":"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Audit","valuename":"ProcessCreationIncludeCmdLine_Enabled","class":"MACHINE","type":"REG_DWORD","data":1},
 {"keyname":"System\\CurrentControlSet\\Control\\Lsa","valuename":"SCENoApplyLegacyAuditPolicy","class":"MACHINE","type":"REG_DWORD","data":1}
]
EOF
samba-tool gpo load "$G" --content=/tmp/aud.json -U administrator >/dev/null

AUD="$SYSVOL/$G/Machine/Microsoft/Windows NT/Audit"
mkdir -p "$AUD"
{
echo "Machine Name,Policy Target,Subcategory,Subcategory GUID,Inclusion Setting,Exclusion Setting,Setting Value"
while IFS=, read -r name guid; do echo ",System,$name,$guid,Success and Failure,,3"; done <<'EOF'
Audit Credential Validation,{0cce923f-69ae-11d9-bed3-505054503030}
Audit Kerberos Authentication Service,{0cce9242-69ae-11d9-bed3-505054503030}
Audit Kerberos Service Ticket Operations,{0cce9240-69ae-11d9-bed3-505054503030}
Audit Logon,{0cce9215-69ae-11d9-bed3-505054503030}
Audit Logoff,{0cce9216-69ae-11d9-bed3-505054503030}
Audit Account Lockout,{0cce9217-69ae-11d9-bed3-505054503030}
Audit Special Logon,{0cce921b-69ae-11d9-bed3-505054503030}
Audit User Account Management,{0cce9235-69ae-11d9-bed3-505054503030}
Audit Security Group Management,{0cce9237-69ae-11d9-bed3-505054503030}
Audit Process Creation,{0cce922b-69ae-11d9-bed3-505054503030}
Audit Audit Policy Change,{0cce922f-69ae-11d9-bed3-505054503030}
Audit File Share,{0cce9224-69ae-11d9-bed3-505054503030}
Audit Removable Storage,{0cce9245-69ae-11d9-bed3-505054503030}
EOF
} > "$AUD/audit.csv"

# register the Audit Policy client-side extension and bump the GPO version so clients re-apply it
DN="CN=$G,CN=Policies,CN=System,$BASE"
EXT=$(ldbsearch -H $SAM -b "$DN" -s base gPCMachineExtensionNames | sed -n 's/^gPCMachineExtensionNames: //p')
AUDEXT='[{F3CCC681-B74C-4060-9F26-CD84525DCA2A}{0F3F3735-573D-9804-99E4-AB2A69BA5FD4}]'
case "$EXT" in *F3CCC681*) ;; *) EXT="$EXT$AUDEXT" ;; esac
VER=$(ldbsearch -H $SAM -b "$DN" -s base versionNumber | sed -n 's/^versionNumber: //p'); VER=$((VER+1))
ldbmodify -H $SAM >/dev/null <<EOF
dn: $DN
changetype: modify
replace: gPCMachineExtensionNames
gPCMachineExtensionNames: $EXT
-
replace: versionNumber
versionNumber: $VER
EOF
sed -i "s/^Version=.*/Version=$VER/" "$SYSVOL/$G/GPT.INI"
samba-tool gpo setlink "$BASE" "$G" -U administrator >/dev/null 2>&1 || true

echo "==> GPO Lab-UserRestrictions (linked to OU=LabUsers): block Control Panel"
U=$(create_gpo "Lab-UserRestrictions"); echo "   $U"
cat > /tmp/usr.json <<'EOF'
[
 {"keyname":"Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\Explorer","valuename":"NoControlPanel","class":"USER","type":"REG_DWORD","data":1}
]
EOF
samba-tool gpo load "$U" --content=/tmp/usr.json -U administrator >/dev/null
samba-tool gpo setlink "OU=LabUsers,$BASE" "$U" -U administrator >/dev/null 2>&1 || true

samba-tool ntacl sysvolreset
echo
echo "==> Result"
samba-tool gpo listall -U administrator | grep -E "GPO|display name|version"
samba-tool gpo getlink "$BASE" -U administrator | sed -n '1,8p'
echo "Done. On WIN11 run:  gpupdate /force   then   gpresult /r /scope computer"
