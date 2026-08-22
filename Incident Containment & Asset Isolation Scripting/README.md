# 🚨 Incident Containment & Asset Isolation Engine

An automated incident response and host isolation engine written in Python. Executes rapid network isolation, process termination, user session revocation, and remote host containment via SSH (`Paramiko`) and system firewalls during active security breaches.

---

## 📌 Overview

When a security compromise or malware outbreak is detected, response time is critical to prevent lateral movement.

This engine automates asset containment actions:
1. **Network Layer Isolation**: Applies immediate firewall rules (`iptables` / `firewalld`) to sever external connectivity while preserving management channels.
2. **Process Containment**: Terminates malicious process PIDs and associated child processes.
3. **Session Revocation**: Drops active SSH and user sessions on compromised hosts.
4. **Remote Isolation via SSH**: Uses `Paramiko` to execute remote containment actions across distributed Linux servers.
5. **Incident Audit Trail**: Logs containment timestamps and generates structured incident response summaries.

---

## ✨ Key Features

- ⚡ **Rapid Host Isolation**: Immediately drops non-essential network interfaces and IP communication.
- 🔑 **Remote Execution Engine**: SSH-based remote asset isolation using `Paramiko`.
- 🛑 **Process Killing Logic**: Forces termination of suspicious process trees (`SIGKILL`).
- 📝 **Incident Logging**: Generates detailed containment logs (`incident_containment.log`) for forensic reviews.
- 🛡️ **Mock Mode Support**: Test response workflows safely without altering system state.

---

## 🏗️ Incident Response Workflow

```
[ Security Alert / SIEM Trigger ]
          │
          ▼
┌────────────────────────────────────────────────────────┐
│           IncidentContainmentManager Engine            │
└───────────────────────────┬────────────────────────────┘
                            │ Target Asset Identified
                            ▼
┌────────────────────────────────────────────────────────┐
│             Containment Execution Pipeline             │
├────────────────────────────────────────────────────────┤
│  1. Revoke Active User Sessions                        │
│  2. Terminate Malicious Process PIDs                   │
│  3. Inject Firewall Isolation Rules (iptables / SSH)   │
│  4. Log Containment Event & Status                     │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│   Asset Quarantined & Forensic Audit Trail Logged      │
└────────────────────────────────────────────────────────┘
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Paramiko**: `pip install paramiko`
- **Root/Sudo Privileges**: Required for live iptables isolation.

---

## 🚀 How to Use

### 1. Run Incident Containment Demo (Mock Mode)
```bash
python3 main.py
```

### 2. Programmatic Python Execution
```python
from main import IncidentContainmentManager, IncidentEvent

manager = IncidentContainmentManager(mode='mock')

# Create incident alert event
event = IncidentEvent(
    asset_ip="192.168.1.150",
    hostname="db-server-01",
    threat_level="CRITICAL",
    malicious_pid=4821,
    description="Ransomware execution pattern detected"
)

# Execute automated containment
response = manager.isolate_asset(event)

print(f"Containment Status: {response['status']}")
print(f"Actions Executed: {response['actions_taken']}")
```

---

## 📊 Sample Output (`incident_containment.log`)

```text
2026-08-22 17:05:00 - INFO - [INCIDENT TRIGGER] Asset: 192.168.1.150 | Severity: CRITICAL
2026-08-22 17:05:01 - INFO - [ACTION] Terminated Process PID: 4821
2026-08-22 17:05:01 - INFO - [ACTION] Applied iptables isolation rules to IP 192.168.1.150
2026-08-22 17:05:02 - INFO - [SUCCESS] Asset 192.168.1.150 successfully quarantined.
```

---

## 🛡️ Defensive Value

- **Lateral Movement Mitigation**: Stops attackers from pivoting across internal network segments.
- **SOAR Integration**: Can be triggered directly by SIEM webhooks or EDR alerts for zero-touch response.
