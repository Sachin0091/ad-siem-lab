#!/bin/bash
# Lab-DeviceControl GPO on DC1: block USB storage + Edge site blocklist. Run as root on DC1.
export PATH=$PATH:/usr/sbin:/sbin
set -euo pipefail
BASE="DC=lab,DC=local"

echo "==> Restarting the Wazuh agent (fixes 'Pending' after the clock change)"
systemctl restart wazuh-agent && echo "   wazuh-agent restarted"

read -rsp "Domain administrator password (typed once, not shown): " PASSWD </dev/tty; echo
export PASSWD
samba-tool user show administrator -U administrator -H ldap://127.0.0.1 >/dev/null 2>&1 || { echo "Wrong password, run again."; exit 1; }
echo "   password OK"

guid_of() { samba-tool gpo listall -U administrator 2>/dev/null | awk -v n="$1" '/^GPO/{g=$3} /display name/{sub(/.*: /,""); if($0==n) print g}' | head -1; }
G=$(guid_of "Lab-DeviceControl")
[ -n "$G" ] || { samba-tool gpo create "Lab-DeviceControl" -U administrator >/dev/null; G=$(guid_of "Lab-DeviceControl"); }
[ -n "$G" ] || { echo "Could not create GPO"; exit 1; }
echo "==> GPO Lab-DeviceControl = $G"

cat > /tmp/dev.json <<'EOF'
[
 {"keyname":"Software\\Policies\\Microsoft\\Windows\\RemovableStorageDevices","valuename":"Deny_All","class":"MACHINE","type":"REG_DWORD","data":1},
 {"keyname":"Software\\Policies\\Microsoft\\Edge","valuename":"URLBlocklist","class":"MACHINE","type":"REG_SZ","data":""},
 {"keyname":"Software\\Policies\\Microsoft\\Edge\\URLBlocklist","valuename":"1","class":"MACHINE","type":"REG_SZ","data":"facebook.com"},
 {"keyname":"Software\\Policies\\Microsoft\\Edge\\URLBlocklist","valuename":"2","class":"MACHINE","type":"REG_SZ","data":"instagram.com"},
 {"keyname":"Software\\Policies\\Microsoft\\Edge\\URLBlocklist","valuename":"3","class":"MACHINE","type":"REG_SZ","data":"tiktok.com"},
 {"keyname":"Software\\Policies\\Microsoft\\Edge\\URLBlocklist","valuename":"4","class":"MACHINE","type":"REG_SZ","data":"x.com"},
 {"keyname":"Software\\Policies\\Microsoft\\Edge","valuename":"InPrivateModeAvailability","class":"MACHINE","type":"REG_DWORD","data":1},
 {"keyname":"Software\\Policies\\Microsoft\\Edge","valuename":"AllowDeletingBrowserHistory","class":"MACHINE","type":"REG_DWORD","data":0}
]
EOF
# drop the placeholder value (keys only need the subkey values)
python3 - <<'PY'
import json; p="/tmp/dev.json"; d=json.load(open(p)); d=[x for x in d if not (x["valuename"]=="URLBlocklist")]; json.dump(d,open(p,"w"))
PY
samba-tool gpo load "$G" --content=/tmp/dev.json -U administrator >/dev/null
samba-tool gpo setlink "$BASE" "$G" -U administrator >/dev/null 2>&1 || true
samba-tool ntacl sysvolreset

echo
echo "==> Lab-DeviceControl applied to the whole domain:"
echo "   - USB / removable storage: deny all access"
echo "   - Edge blocks: facebook.com instagram.com tiktok.com x.com"
echo "   - Edge InPrivate disabled, deleting browser history disabled"
samba-tool gpo getlink "$BASE" -U administrator | grep -E "Name"
