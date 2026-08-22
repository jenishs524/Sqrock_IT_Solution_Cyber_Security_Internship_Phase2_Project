# 🛡️ Automated Threat Intel IP Blocking Pipeline

A dynamic Threat Intelligence ingestion and firewall automation pipeline. Fetches malicious IP indicators from multiple threat feeds, deduplicates indicators, caches active blocklists in Redis, and dynamically updates system firewall policies (`iptables`, `firewalld`, `ufw`).

---

## 📌 Overview

Threat intelligence is only actionable when integrated into real-time perimeter defense. This tool automates the lifecycle of IP indicators of compromise (IOCs):
1. **Multi-Feed Ingestion**: Pulls malicious IP feeds from sources like AbuseIPDB, AlienVault OTX, Cisco Talos, and Spamhaus DROP.
2. **Parsing & Validation**: Validates IPv4/IPv6 addresses, removing invalid or duplicate entries.
3. **Firewall Enforcement**: Translates threat indicators into system firewall rules (`iptables`, `firewalld`, `ufw`, or `mock` testing mode).
4. **State Persistence**: Caches active blocklists in Redis and exports formatted blocklist files and JSON audit reports.

---

## ✨ Key Features

- 📡 **Multi-Source Ingestion**: Configurable feed management with API key support and last-fetch timestamps.
- 🔍 **Strict IP Validation**: Utilizes Python's native `ipaddress` library to filter bad input.
- 🧱 **Firewall Integration**:
  - `iptables`: Appends `DROP` rules to `INPUT` chain.
  - `firewalld`: Executes `firewall-cmd` rich rules.
  - `ufw`: Enforces `ufw deny from <IP>`.
  - `mock`: Safe sandbox execution mode for testing without root access.
- ⚡ **Redis Integration**: Pushes blocked IP sets into Redis with automatic expiration (TTL).
- 📑 **Audit Trail & Reporting**: Exports `blocklist.txt`, `threat_intel_report.json`, and appends events to `threat_intel.log`.

---

## 🏗️ Architecture & Workflow

```
┌────────────────────────────────────────────────────────┐
│           Threat Intelligence Feeds                    │
│ (AbuseIPDB / AlienVault / Cisco Talos / Spamhaus DROP) │
└───────────────────────────┬────────────────────────────┘
                            │ Fetch IOCs
                            ▼
┌────────────────────────────────────────────────────────┐
│             ThreatIntelPipeline Engine                 │
│         - IP Validation & Parsing                      │
│         - Deduplication & History Tracking             │
└──────────────┬────────────────────────────┬────────────┘
               │                            │
               ▼                            ▼
┌─────────────────────────────┐  ┌──────────────────────┐
│  Firewall Enforcement Engine│  │ Redis Blocklist Cache│
│ (iptables / firewalld / ufw)│  │ (Key: `blocked_ips`) │
└─────────────────────────────┘  └──────────────────────┘
               │
               ▼
┌────────────────────────────────────────────────────────┐
│       Artifact Exports: blocklist.txt,                 │
│       threat_intel_report.json, threat_intel.log       │
└────────────────────────────────────────────────────────┘
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Redis (Optional)**: `pip install redis`
- **Root/Sudo Privileges**: Required only when enforcing live firewall rules (`iptables`/`ufw`/`firewalld`).

---

## 🚀 How to Use

### 1. Run Pipeline in Mock Mode (No Sudo Required)
```bash
python3 main.py
```

### 2. Python Script Integration (Live Firewall Mode)
```python
from main import ThreatIntelPipeline

# Initialize pipeline with iptables enforcement
pipeline = ThreatIntelPipeline(firewall_type='iptables')

# Add custom feed
pipeline.add_feed("Custom SOC List", "https://internal-soc.local/bad_ips.txt")

# Execute ingestion & blocking
results = pipeline.run_pipeline()
print(f"Blocked {results['blocking_results']['blocked_new']} new malicious IPs")

# Export updated blocklist
pipeline.export_blocklist("blocklist.txt")
```

---

## 📊 Sample Report Structure (`threat_intel_report.json`)

```json
{
  "timestamp": "2026-08-22T17:05:00Z",
  "total_blocked_ips": 12,
  "blocked_ips": [
    "45.33.32.156",
    "104.248.0.82",
    "185.130.5.253"
  ],
  "statistics": {
    "total_fetched": 12,
    "total_blocked": 12,
    "block_rate": "100.0%"
  }
}
```

---

## 🛡️ Defensive Value

- **Automated SOC Operations**: Eliminates manual firewall rule entry during active attack campaigns.
- **Zero-Trust Perimeter**: Dynamically blocks known command-and-control (C2) nodes and botnets.
- **Fail-Safe Testing**: Supports mock mode for dev/ci testing before deploying to production firewalls.
