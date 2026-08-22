# 🔍 SQL Injection (SQLi) Log Detection Engine

A SIEM-capable log analytics and SQL Injection (SQLi) threat detection engine written in Python. Parses web server access logs (Apache, Nginx, Flask), applies multi-pattern detection signatures, decodes URL-encoded payloads, calculates anomaly thresholds per source IP, and outputs structured alert reports.

---

## 📌 Overview

SQL Injection remains one of the most critical threats to web application databases. Attackers frequently test payloads via query strings and POST forms, leaving signatures in web server log files.

This engine automates log threat hunting:
1. **Multi-Format Log Parsing**: Parses standard Combined Log Format (CLF), Nginx access logs, and JSON logs.
2. **Payload Decoding**: Normalizes hex, URL-encoded, and unicode payloads to reveal obfuscated injection strings.
3. **Comprehensive Pattern Rules**:
   - **Error-Based SQLi**: Identifies single quote escapes, syntax syntax errors, `UNION SELECT`.
   - **Boolean / Blind SQLi**: Detects `OR 1=1`, `AND 1=1`, `HAVING 1=1`.
   - **Time-Based Blind SQLi**: Flags SQL sleeping functions (`SLEEP()`, `WAITFOR DELAY`, `pg_sleep()`).
   - **Stacked Queries**: Detects inline statement terminators (`; DROP TABLE`, `; UPDATE`).
4. **IP Anomaly Scoring**: Aggregates attack frequencies per client IP to flag automated vulnerability scanners (e.g. `sqlmap`).

---

## ✨ Key Features

- 📜 **Log Parsing Engine**: Flexible regex-based log parsing for web access logs.
- 🔓 **Deep Payload Unpacking**: Decodes URL-encoded payload layers.
- 🎯 **Advanced Heuristic Signature Rules**: Pre-configured signature sets targeting major database dialects (MySQL, PostgreSQL, MSSQL, SQLite, Oracle).
- 📊 **Attacker IP Profiling**: Groups suspicious transactions by source IP and generates risk scores.
- 📄 **JSON Alert Export**: Writes alerts to `sqli_alerts.json` for ingestion into SIEM platforms.

---

## 🏗️ Processing Workflow

```
[ Web Access Logs (Apache / Nginx / Flask) ]
                     │
                     ▼
┌────────────────────────────────────────────────────────┐
│            SQLInjectionDetector Engine                 │
├────────────────────────────────────────────────────────┤
│  1. Parse Log Line Fields (IP, Timestamp, URI, Method) │
│  2. URL & Hex Decoding of Query Strings                │
│  3. Execute SQLi Heuristic Signature Rules             │
│  4. Update Source IP Anomaly Counter                   │
└───────────────────────────┬────────────────────────────┘
                            │
               ┌────────────┴────────────┐
               ▼                         ▼
    [ Signature Matched ]       [ Normal Request ]
               │                         │
               ▼                         ▼
      Generate SIEM Alert        Ignore & Continue
      Write to `sqli_alerts.json`
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+** (Standard library only; no external dependencies required).

---

## 🚀 How to Use

### 1. Run Log Detector Demo
```bash
python3 main.py
```
*(Executes log analysis against a sample log stream containing benign and malicious SQLi payloads)*

### 2. Programmatic Python Execution
```python
from main import SQLInjectionDetector

detector = SQLInjectionDetector()

# Sample web access log line
log_line = '192.168.1.100 - - [22/Aug/2026:17:05:00 +0000] "GET /products.php?id=1%20UNION%20SELECT%201,username,password%20FROM%20users HTTP/1.1" 200 4523'

# Process log line
alert = detector.process_log_line(log_line)

if alert:
    print(f"🚨 SQLi Detected from IP: {alert['ip']}")
    print(f"  Pattern Matched: {alert['rule_matched']}")
    print(f"  Payload: {alert['payload']}")
```

---

## 📊 Sample Output Alert (`sqli_alerts.json`)

```json
{
  "timestamp": "2026-08-22T17:05:00Z",
  "ip": "192.168.1.100",
  "rule_matched": "Union-Based SQL Injection",
  "risk_score": 9,
  "payload": "1 UNION SELECT 1,username,password FROM users",
  "uri": "/products.php?id=1%20UNION%20SELECT%201,username,password%20FROM%20users"
}
```

---

## 🛡️ Defensive Value

- **Threat Hunting**: Allows SOC analysts to parse historical access logs for undetected exploitation attempts.
- **Attacker Profiling**: Identifies malicious source IPs for immediate firewall blocklisting.
