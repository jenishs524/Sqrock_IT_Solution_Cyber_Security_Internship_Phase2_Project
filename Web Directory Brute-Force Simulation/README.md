# 🔎 Web Directory Brute-Force & Fuzzing Engine

A multithreaded web directory discovery and endpoint fuzzing tool written in Python. Iterates wordlists across web servers to discover hidden directories, backup files, configuration leaks (`config.php`, `.env`, `backup.sql`), and administrative portals. Includes a local test web server (`test_website/`) for safe simulation.

---

## 📌 Overview

Hidden files and unlinked administrative panels represent common attack surfaces. Attackers use brute-force directory fuzzing to discover exposed endpoints.

This project delivers a high-performance content discovery tool:
1. **Multithreaded Fuzzing Engine**: Uses `ThreadPoolExecutor` for fast HTTP HEAD/GET request probing.
2. **Smart Extension Appending**: Appends custom extension lists (`.php`, `.html`, `.sql`, `.bak`, `.zip`, `.txt`) to target paths.
3. **Wildcard & Error Handling**: Filters out false-positive 404 responses and redirects.
4. **Included Test Environment (`test_website/`)**: Provides an isolated local web environment to test and benchmark directory fuzzing logic safely.

---

## ✨ Key Features

- ⚡ **Concurrent Multithreading**: Configurable thread worker pool for maximum request throughput.
- 🎯 **HTTP Status Filtering**: Categorizes status responses (`200 OK`, `301/302 Redirect`, `403 Forbidden`).
- 📁 **Extension Expansion**: Automatically tests backup and source code extensions.
- 🧪 **Local Test Web Server**: Pre-configured test application directory with hidden endpoints (`/admin.html`, `/config.php`, `/backup.sql`).
- 📄 **JSON Report Export**: Saves discovered endpoints, status codes, and response content lengths.

---

## 🏗️ Architecture & Fuzzing Workflow

```
[ Target Base URL & Wordlist ]
              │
              ▼
┌────────────────────────────────────────────────────────┐
│             AdvancedDirectoryScanner Engine            │
└───────────────────────────┬────────────────────────────┘
                            │ Multithreaded Request Worker Pool
                            ▼
┌────────────────────────────────────────────────────────┐
│           HTTP HEAD/GET Probe Dispatcher               │
└───────────────────────────┬────────────────────────────┘
                            │ Response Analysis
                            ▼
┌────────────────────────────────────────────────────────┐
│            Response Status Filter & Classifier         │
├────────────────────────────────────────────────────────┤
│  - 200 OK: Valid Endpoint Discovered                    │
│  - 403 Forbidden: Restricted Directory                 │
│  - 301/302: Path Redirect                              │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│       Discovered Endpoints Summary & Report Output     │
└────────────────────────────────────────────────────────┘
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Requests**: `pip install requests`

---

## 🚀 How to Use

### 1. Execute Local Simulation Demo
```bash
python3 main.py
```
*(Automatically hosts the included `test_website` directory on `http://127.0.0.1:8000` and executes a directory discovery scan)*

### 2. Programmatic Python Execution
```python
from main import AdvancedDirectoryScanner

scanner = AdvancedDirectoryScanner(
    threads=20,
    extensions=['.php', '.html', '.bak', '.sql']
)

# Wordlist paths to test
wordlist = ['admin', 'config', 'dashboard', 'backup', 'api', 'uploads']

# Perform scan
results = scanner.scan_target("http://127.0.0.1:8000", wordlist)

for item in results:
    print(f"[{item.status_code}] Path: {item.path} | Size: {item.content_length} bytes")
```

---

## 📊 Sample Output Report

```text
======================================================================
WEB DIRECTORY BRUTE-FORCE SIMULATION
======================================================================

Target: http://127.0.0.1:8000
Threads: 20

Discovered Endpoints:
----------------------------------------------------------------------
[200 OK]          /index.html         (Size: 1240 bytes)
[200 OK]          /admin.html         (Size: 856 bytes)
[200 OK]          /config.php         (Size: 412 bytes)
[200 OK]          /backup.sql         (Size: 15420 bytes)
[403 Forbidden]   /dashboard/         (Size: 280 bytes)
----------------------------------------------------------------------
Scan results exported to: directory_scan_results.json
```

---

## 🛡️ Defensive Value

- **Attack Surface Audit**: Discovers unlinked development files, exposed database backups, and insecure administrative panels before attackers locate them.
- **Web Hardening**: Informs web server configuration rules (e.g. blocking access to `.sql` or `.bak` files in Nginx/Apache).
