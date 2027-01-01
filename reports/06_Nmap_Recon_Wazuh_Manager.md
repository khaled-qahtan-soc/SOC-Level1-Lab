# SOC Investigation Report #06: Network Reconnaissance Against Wazuh Manager (Ports 1514/1515)

## 1. Incident Summary
- Date: 2026-12-31
- Environment: VMware Home Lab (Kali Linux Attacker -> Ubuntu Wazuh Manager 5.0.0)
- Source IP (Attacker): 192.168.29.128 (Kali Linux)
- Target IP (Victim): 192.168.29.129 (Ubuntu Wazuh Manager)
- Targeted Ports: 1514/tcp (wazuh-manager-remoted), 1515/tcp (wazuh-manager-authd)
- MITRE ATT&CK Mapping: T1046 (Network Service Discovery)
- Verdict: True Positive (Simulated Reconnaissance / Purple Team Exercise)

---

## 2. Activity & Evidence (IOCs)
During a controlled reconnaissance simulation using nmap -sV from Kali Linux against the Wazuh Manager, raw logs were inspected via /var/wazuh-manager/logs/wazuh-manager.log.

Key Log Artifacts:
- **Port 1514 (remoted):**
  `text
  WARNING: Too big message size from '192.168.29.128', socket 39 (and 22 more like it in the last 92 s)
