# 🛡️ Web Application Security & Defensive Automation Suite

A comprehensive, enterprise-grade suite of **Python-based defensive security tools, automated threat analysis engines, WAF logic, network scanners, and security audit utilities**. 

This portfolio demonstrates practical implementations of modern blue-teaming, threat detection, incident containment, DevSecOps automation, and security hardening practices.

---

## 📌 Executive Summary

Modern cyber defense requires automated detection, proactive vulnerability identification, rapid incident response, and continuous auditing. This repository contains 15 specialized security projects built to simulate, detect, mitigate, and audit critical web application and infrastructure vulnerabilities.

Each project is self-contained with zero reliance on external binary dependencies where possible, ensuring high portability across enterprise Linux environments.

---

## 📂 Project Directory Structure & Modules

| # | Project Module | Domain | Key Technology Stack |
|---|---|---|---|
| **01** | [`API Rate Limiting Token Bucket Logic`](./API%20Rate%20Limiting%20Token%20Bucket%20Logic) | Application Defense | Python 3, Flask, Redis, Lua |
| **02** | [`Automated Threat Intel IP Blocking Pipeline`](./Automated%20Threat%20Intel%20IP%20Blocking%20Pipeline) | Threat Intelligence & SOC | Python 3, Redis, iptables/ufw |
| **03** | [`Automated Vulnerability Report Aggregator`](./Automated%20Vulnerability%20Report%20Aggregator) | DevSecOps & Vulnerability Mgmt | Python 3, Dataclasses, HTML/JSON |
| **04** | [`Building a Custom Web Application Firewall (WAF) Engine`](./Building%20a%20Custom%20Web%20Application%20Firewall%20(WAF)%0AEngine) | Web Defense & Middleware | Python 3, Flask, Regex Engine |
| **05** | [`Cross-Site Scripting (XSS) Payload Sanitizer`](./Cross-Site%20Scripting%20(XSS)%20Payload%20Sanitizer%20) | Web Application Security | Python 3, Tokenization, Base64/HTML |
| **06** | [`Docker Container Misconfiguration Scanner`](./Docker%20Container%20Misconfiguration%20Scanner%20) | Infrastructure & Container Security | Python 3, Subprocess / Docker API |
| **07** | [`File Upload Vulnerability & Magic Bytes Validator`](./File%20Upload%20Vulnerability%20&%20Magic%20Bytes%20ValidatorFile%20Upload%20Vulnerability%20&%20Magic%20Bytes%20Validator) | Web Defense & Input Sanitization | Python 3, `python-magic`, Hashes |
| **08** | [`Final Project: Automated Web Vulnerability Scanner`](./Final%20Project:%20Automated%20Web%20Vulnerability%20Scanner) | Offensive Simulation / DAST | Python 3, Requests, Multithreading |
| **09** | [`HTTP Security Header Analysis`](./HTTP%20Security%20Header%20Analysis%20) | Perimeter Audit & Compliance | Python 3, SSL/TLS, OpenSSL |
| **10** | [`Incident Containment & Asset Isolation Scripting`](./Incident%20Containment%20&%20Asset%20Isolation%20Scripting) | Incident Response & SOAR | Python 3, Paramiko (SSH), Subprocess |
| **11** | [`Local Network Port & Service Scanning`](./Local%20Network%20Port%20&%20Service%20Scanning%20) | Network Security & Asset Discovery | Pure Python Sockets, Threading |
| **12** | [`Postgres Database Credential Auditing`](./Postgres%20Database%20Credential%20Auditing%20) | Database Hardening & IAM | Python 3, `psycopg2`, PostgreSQL |
| **13** | [`SIEM Alert Trigger Automation via Webhooks`](./SIEM%20Alert%20Trigger%20Automation%20via%20Webhooks) | SOC Automation & Alerting | Python 3, Webhooks, HMAC-SHA256 |
| **14** | [`SQL Injection (SQLi) Log Detection Engine`](./SQL%20Injection%20(SQLi)%20Log%20Detection%20Engine%20) | SIEM / Log Analytics | Python 3, Regex Pattern Engine |
| **15** | [`Web Directory Brute-Force Simulation`](./Web%20Directory%20Brute-Force%20Simulation%20) | Security Auditing / Fuzzing | Python 3, Requests, ThreadPool |

---

## ⚙️ General Installation & Prerequisites

To run any or all of the defensive tools in this suite, ensure your system has **Python 3.8+** installed.

### 1. Clone the Repository
```bash
git clone https://github.com/your-username/web-application-security-defensive-automation.git
cd web-application-security-defensive-automation
```

### 2. Set Up Python Virtual Environment
```bash
python3 -m venv venv
source venv/bin/activate
```

### 3. Install Universal Dependencies
```bash
pip install requests flask redis psycopg2-binary paramiko python-magic
```

---

## 🚀 Suite Quick-Start Guide

Each directory contains a self-contained `main.py` script that can be executed independently. Navigate into any project folder and refer to its individual `README.md` for dedicated flags, configurations, and test suites.

### Example: Running the Custom WAF Engine
```bash
cd "Building a Custom Web Application Firewall (WAF) Engine"
python3 main.py
```

### Example: Running the Local Network Scanner
```bash
cd "Local Network Port & Service Scanning "
python3 main.py
```

### Example: Running the Threat Intel IP Blocking Pipeline
```bash
cd "Automated Threat Intel IP Blocking Pipeline"
python3 main.py
```

---

## 🛡️ Core Defensive Pillars Covered

1. **Active Perimeter Defense**: Custom WAF engines, API rate limiters, threat feed ingestion, dynamic firewall rule updates.
2. **Log Analytics & SIEM Integration**: Log parsing for SQLi signatures, HMAC-signed webhook alert dispatchers.
3. **Application Security & Hardening**: Input sanitization (XSS), Magic byte file validation, HTTP header compliance.
4. **Infrastructure & Cloud Auditing**: Docker container configuration auditor, Postgres database IAM audit.
5. **SOAR & Incident Response**: Automated network host isolation via SSH/iptables upon breach detection.

---

## 📄 License & Disclaimer

**Disclaimer**: The tools provided in this repository are for educational, security research, and defensive auditing purposes only. Authorized consent is required prior to running scanners or audits against non-owned infrastructure.
