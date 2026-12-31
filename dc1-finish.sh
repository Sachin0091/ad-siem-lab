#!/bin/bash
# Finish DC1 setup after dc1-setup.sh stopped at the Wazuh step (DNS pointed at a not-yet-running Samba).
export PATH=$PATH:/usr/sbin:/sbin
set -euo pipefail

echo "==> Starting Samba AD DC now (it serves DNS and forwards to 192.168.182.2)"
systemctl start samba-ad-dc
sleep 5
host deb.debian.org 127.0.0.1 >/dev/null || { echo "Samba DNS not answering, using gateway DNS temporarily"; printf "nameserver 192.168.182.2\n" > /etc/resolv.conf; TMPDNS=1; }

echo "==> Wazuh agent -> SIEM on the Mac (192.168.182.1)"
apt-get install -y gnupg curl
curl -fsSL https://packages.wazuh.com/key/GPG-KEY-WAZUH | gpg --dearmor --yes -o /usr/share/keyrings/wazuh.gpg
echo "deb [signed-by=/usr/share/keyrings/wazuh.gpg] https://packages.wazuh.com/4.x/apt/ stable main" > /etc/apt/sources.list.d/wazuh.list
apt-get update
WAZUH_MANAGER=192.168.182.1 WAZUH_AGENT_NAME=DC1 apt-get install -y wazuh-agent=4.14.1-1
grep -q log.samba /var/ossec/etc/ossec.conf || cat >> /var/ossec/etc/ossec.conf <<'EOF'
<ossec_config>
  <localfile><log_format>syslog</log_format><location>/var/log/samba/log.samba</location></localfile>
  <localfile><log_format>journald</log_format><location>journald</location></localfile>
</ossec_config>
EOF
systemctl enable wazuh-agent

[ "${TMPDNS:-0}" = 1 ] && printf "search lab.local\nnameserver 127.0.0.1\n" > /etc/resolv.conf

cat > /root/lab-objects.sh <<'EOF'
#!/bin/bash
samba-tool ou create "OU=LabUsers,DC=lab,DC=local"
samba-tool ou create "OU=LabComputers,DC=lab,DC=local"
for u in alice bob; do
  read -rsp "Choose a NEW password for $u (8+ chars, upper, lower, digit): " P </dev/tty; echo
  samba-tool user create $u "$P" --userou=OU=LabUsers
done
samba-tool group add HelpDesk && samba-tool group addmembers HelpDesk alice
echo "Done. Checks:"; host -t SRV _ldap._tcp.lab.local; samba-tool domain level show
EOF
chmod +x /root/lab-objects.sh

echo
echo "DC1 finished. Rebooting in 5 s onto its fixed address 192.168.182.10."
sleep 5
reboot
