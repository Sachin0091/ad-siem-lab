# Active Directory and SIEM home lab

Scripts and a step-by-step guide for a small Active Directory lab monitored by Wazuh, built to run on an Apple silicon Mac with 8 GB of RAM.

- **Domain controller:** Samba AD DC on Debian ARM
- **Client:** Windows 11 ARM, joined to the domain, with Sysmon and a Wazuh agent
- **SIEM:** Wazuh in Docker on the Mac
- **Practice:** Group Policy exercises, Windows audit policy, and attack-and-detect exercises

Start with the [lab guide](AD-GPO-SIEM-Lab-Guide.md).

| File | Purpose |
|---|---|
| `dc1-setup.sh` | Builds the domain controller |
| `dc1-finish.sh` | Completes the setup if `dc1-setup.sh` stops at the Wazuh step |
| `dc1-gpos.sh` | Creates the lab Group Policy objects |
| `dc1-gpo2.sh` | Adds a policy that blocks USB storage and listed sites in Edge |
| `win11-setup.ps1` | Auditing, Sysmon, Wazuh agent and domain join |
| `win11-edr.ps1` | Defender hardening, attack surface reduction rules and USB auditing |

Read each script before running it. They change system settings, use fixed `192.168.182.x` addresses, and are meant for disposable virtual machines. Run the attack exercises only against your own lab.
