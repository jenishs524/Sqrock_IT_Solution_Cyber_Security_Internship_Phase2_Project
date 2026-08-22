# 🐘 PostgreSQL Database Credential & Security Auditor

An automated PostgreSQL database security auditor and credential auditor written in Python. Evaluates database role strength, weak default password usage, `pg_hba.conf` access controls, SSL configuration, superuser privileges, and password hashing algorithms (`md5` vs `scram-sha-256`).

---

## 📌 Overview

PostgreSQL databases storing sensitive enterprise data are prime targets for credential attacks and misconfiguration exploitation.

This tool automates PostgreSQL security audits:
1. **Weak Credential Auditing**: Safely tests default credentials and common dictionary passwords against database roles.
2. **Privilege & IAM Audit**: Identifies accounts granted excessive `SUPERUSER`, `CREATEDB`, or `CREATEROLE` privileges.
3. **Authentication Hardening Audit**: Verifies password hashing mechanisms (flagging deprecated `md5` hashes in favor of `scram-sha-256`).
4. **Network & SSL Security**: Checks if SSL/TLS is enforced for database connections.

---

## ✨ Key Features

- 🔑 **Credential Auditing Engine**: Safe dictionary credential testing using native `psycopg2` driver interfaces.
- 🛡️ **Privilege Escalation Detection**: Audits `pg_roles` and schema ownership to highlight excessive permissions.
- 🔐 **Password Hash Inspection**: Flags insecure password encryption algorithms.
- 📊 **Risk Rating & Scoring**: Assigns severity scores (CRITICAL, HIGH, MEDIUM, LOW) with remediation steps.
- 📄 **Structured Audit Reports**: Exports findings to JSON reports.

---

## 🏗️ Audit Architecture

```
┌────────────────────────────────────────────────────────┐
│           PostgresCredentialAuditor Engine             │
└───────────────────────────┬────────────────────────────┘
                            │ Connect to Database Target
                            ▼
┌────────────────────────────────────────────────────────┐
│              Database Security Audit Checks            │
├────────────────────────────────────────────────────────┤
│  1. Test Default / Weak Role Passwords                 │
│  2. Audit `pg_roles` for Excessive Superusers          │
│  3. Verify Password Encryption (scram-sha-256 vs md5) │
│  4. Inspect Connection SSL Enforce Settings            │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│       JSON Findings Report & Remediation Recommendations│
└────────────────────────────────────────────────────────┘
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **psycopg2**: `pip install psycopg2-binary`

---

## 🚀 How to Use

### 1. Run Audit Demo
```bash
python3 main.py
```

### 2. Programmatic Python Execution
```python
from main import PostgresCredentialAuditor

auditor = PostgresCredentialAuditor(
    host="127.0.0.1",
    port=5432,
    database="postgres"
)

# Run security audit checks
findings = auditor.run_full_audit()

for finding in findings:
    print(f"[{finding.severity}] {finding.title}")
    print(f"  Description: {finding.description}")
    print(f"  Fix: {finding.remediation}")
```

---

## 📊 Sample Audit Finding Output

```json
{
  "title": "Weak Password Hashing Algorithm (MD5)",
  "severity": "HIGH",
  "description": "Database user 'app_user' uses MD5 password hashing, which is vulnerable to offline rainbow table attacks.",
  "remediation": "Update 'password_encryption = scram-sha-256' in postgresql.conf and re-encrypt user passwords."
}
```

---

## 🛡️ Defensive Value

- **IAM Hardening**: Enforces the principle of least privilege across database roles.
- **Database Compliance**: Helps achieve compliance with CIS PostgreSQL Benchmarks and HIPAA/PCI database storage requirements.
