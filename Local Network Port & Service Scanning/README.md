# ⚡ Local Network Port & Service Scanner

A multithreaded, pure-Python network scanner and service fingerprinting engine. Performs rapid TCP port scanning, service banner grabbing, OS fingerprinting heuristics, and subnet discovery **without requiring external binaries like Nmap**.

---

## 📌 Overview

Asset discovery and port auditing are fundamental to network security hygiene. Many restricted environments lack third-party tools like Nmap.

This project delivers a portable network auditing solution using Python's native `socket` interface:
1. **Multithreaded Architecture**: Utilizes `concurrent.futures` for fast port discovery across IP ranges.
2. **Service & Version Fingerprinting**: Reads service banners (HTTP, SSH, FTP, SMTP, MySQL, Postgres, Redis) to identify application versions.
3. **OS Heuristics**: Analyzes TCP window size and TTL parameters for OS fingerprinting.
4. **Export Formats**: Outputs findings to clean terminal tables and structured JSON files.

---

## ✨ Key Features

- 🚀 **Pure Python Implementation**: Zero external binary dependencies; runs on any system with Python 3 installed.
- ⚡ **Concurrent Multithreaded Engine**: Efficient socket pool handling with customizable connection timeouts.
- 🏷️ **Banner Grabbing**: Probes open ports to extract service version strings.
- 🌐 **CIDR Subnet Support**: Scans individual host IPs or full subnets (e.g. `192.168.1.0/24`).
- 📄 **JSON Export**: Saves structured scan metrics for report generation.

---

## 🏗️ Scanner Pipeline

```
[ Target CIDR / IP Input ] ──► [ Multithreaded Socket Worker Pool ]
                                           │
                                           ▼
                                  [ TCP Connect Probe ]
                                           │
                       ┌───────────────────┴───────────────────┐
                       ▼                                       ▼
                 [ Port Closed ]                         [ Port Open ]
                                                               │
                                                               ▼
                                                     [ Banner Grab & Service ]
                                                     [ Version Identification ]
                                                               │
                                                               ▼
                                                     [ JSON & Console Report ]
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+** (Standard library only; no external packages needed).

---

## 🚀 How to Use

### 1. Run Built-In Demonstration Scan
```bash
python3 main.py
```

### 2. Programmatic Python Execution
```python
from main import AdvancedNetworkScanner

scanner = AdvancedNetworkScanner()

# Scan target host for top ports
results = scanner.scan_target(
    target="127.0.0.1",
    ports=[21, 22, 80, 443, 3306, 5432, 6379, 8080],
    timeout=1.0
)

print(f"Host Status: {results['status']}")
for open_port in results['open_ports']:
    print(f"Port {open_port['port']}/TCP | Service: {open_port['service']} | Banner: {open_port['banner']}")
```

---

## 📊 Sample Terminal Output

```text
======================================================================
LOCAL NETWORK PORT & SERVICE SCANNER
======================================================================

Target: 127.0.0.1
Scan Duration: 0.42 seconds

Open Ports Found: 3
----------------------------------------------------------------------
PORT     STATE    SERVICE       BANNER / VERSION
22/tcp   OPEN     SSH           SSH-2.0-OpenSSH_8.9p1 Ubuntu
80/tcp   OPEN     HTTP          nginx/1.18.0
6379/tcp OPEN     REDIS         Redis key-value store
----------------------------------------------------------------------
Scan report saved to: scan_results.json
```

---

## 🛡️ Defensive Value

- **Unsanctioned Service Discovery**: Identifies rogue services or unintended open ports exposed on internal networks.
- **High Portability**: Ideal for jump-boxes or restricted environments where third-party binary installation is prohibited.
