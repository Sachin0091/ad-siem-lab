#!/bin/bash
export PATH=$PATH:/usr/sbin:/sbin
# DC1 setup: Samba AD Domain Controller for LAB.LOCAL (run as root on the fresh Debian VM)
set -euo pipefail

IP=192.168.182.10
GW=192.168.182.2
REALM=LAB.LOCAL
DOMAIN=LAB

[ "$(id -u)" -eq 0 ] || { echo "Run as root (su -)"; exit 1; }

IFACE=$(ip -o -4 route show to default | awk '{print $5}' | head -1)
echo "==> Network interface: $IFACE"

echo "==> Choose the domain Administrator password (8+ chars, upper, lower, digit):"
while true; do
  read -rsp "Password: " P1 </dev/tty; echo
  read -rsp "Again:    " P2 </dev/tty; echo
  [ "$P1" = "$P2" ] && [ ${#P1} -ge 8 ] && break
  echo "Passwords differ or too short, try again."
done

echo "==> Hostname and hosts file"
hostnamectl set-hostname dc1
sed -i '/dc1/d' /etc/hosts
echo "$IP dc1.lab.local dc1" >> /etc/hosts

echo "==> Installing Samba and tools"
export DEBIAN_FRONTEND=noninteractive
echo "krb5-config krb5-config/default_realm string $REALM" | debconf-set-selections
echo "krb5-config krb5-config/kerberos_servers string dc1.lab.local" | debconf-set-selections
echo "krb5-config krb5-config/admin_server string dc1.lab.local" | debconf-set-selections
apt-get update
apt-get install -y samba winbind krb5-user smbclient ldb-tools dnsutils chrony acl attr open-vm-tools

echo "==> Provisioning the domain"
systemctl disable --now smbd nmbd winbind 2>/dev/null || true
systemctl unmask samba-ad-dc
[ -f /etc/samba/smb.conf ] && mv /etc/samba/smb.conf /etc/samba/smb.conf.orig
samba-tool domain provision --use-rfc2307 --realm=$REALM --domain=$DOMAIN \
  --server-role=dc --dns-backend=SAMBA_INTERNAL --host-ip=$IP --adminpass="$P1"
unset P1 P2

sed -i "/\[global\]/a \\\tdns forwarder = $GW\n\tlog level = 1 auth_audit:3 auth_json_audit:3" /etc/samba/smb.conf
cp /var/lib/samba/private/krb5.conf /etc/krb5.conf

echo "==> Static IP $IP"
cat > /etc/network/interfaces <<EOF
source /etc/network/interfaces.d/*
auto lo
iface lo inet loopback
auto $IFACE
iface $IFACE inet static
  address $IP/24
  gateway $GW
EOF
rm -f /etc/resolv.conf
printf "search lab.local\nnameserver 127.0.0.1\n" > /etc/resolv.conf

echo "==> Time service for Windows clients"
grep -q ntpsigndsocket /etc/chrony/chrony.conf || printf "allow 192.168.182.0/24\nntpsigndsocket /var/lib/samba/ntp_signd\n" >> /etc/chrony/chrony.conf
chown root:_chrony /var/lib/samba/ntp_signd 2>/dev/null || true
chmod 750 /var/lib/samba/ntp_signd 2>/dev/null || true

systemctl enable samba-ad-dc chrony

echo "==> Wazuh agent -> SIEM on the Mac (192.168.182.1)"
apt-get install -y gnupg curl
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update
WAZUH_MANAGER=192.168.182.1 WAZUH_AGENT_NAME=DC1 apt-get install -y wazuh-agent=4.14.1-1
cat >> /var/ossec/etc/ossec.conf <<'EOF'
<ossec_config>
  <localfile><log_format>syslog</log_format><location>/var/log/samba/log.samba</location></localfile>
  <localfile><log_format>journald</log_format><location>journald</location></localfile>
</ossec_config>
EOF
systemctl enable wazuh-agent

echo "==> Practice OUs, users and group get created after reboot by /root/lab-objects.sh"
cat > /root/lab-objects.sh <<'EOF'
#!/bin/bash
samba-tool ou create "OU=LabUsers,DC=lab,DC=local"
samba-tool ou create "OU=LabComputers,DC=lab,DC=local"
for u in alice bob; do
  read -rsp "Password for $u: " P; echo
  samba-tool user create $u "$P" --userou=OU=LabUsers
done
samba-tool group add HelpDesk && samba-tool group addmembers HelpDesk alice
echo "Done. Checks:"; host -t SRV _ldap._tcp.lab.local; samba-tool domain level show
EOF
chmod +x /root/lab-objects.sh

echo
echo "All set. Rebooting in 5 s. After reboot, log in as root and run:  /root/lab-objects.sh"
sleep 5
reboot
