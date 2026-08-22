# 🔒 HTTP Security Header & TLS/SSL Auditor

An advanced HTTP security header auditing and TLS/SSL configuration analysis engine written in Python. Evaluates web server security posture against OWASP Secure Headers guidelines, grades security compliance from A+ to F, and checks SSL/TLS handshake security.

---

## 📌 Overview

HTTP security headers provide a critical layer of defense against clickjacking, cross-site scripting, MIME-sniffing, and downgrade attacks.

This tool audits web perimeters by:
1. Fetching HTTP headers and assessing configurations for `Content-Security-Policy`, `Strict-Transport-Security`, `X-Frame-Options`, `X-Content-Type-Options`, `Referrer-Policy`, and `Permissions-Policy`.
2. Inspecting TLS/SSL handshakes, supported protocol versions (TLS 1.2/1.3), cipher strength, and certificate validity dates.
3. Computing an overall security grade (A+ to F) with clear remediation instructions for missing or misconfigured headers.

---

## ✨ Key Features

- 📊 **Security Grading System**: Calculates weighted security scores and assigns letter grades (A+ to F).
- 🛡️ **OWASP Alignment**: Evaluates headers against OWASP Security Headers guidelines.
- 🔑 **TLS/SSL Handshake Audit**: Checks TLS versions, certificate expiration, cipher strength, and HSTS preloading.
- ⚡ **Concurrent Target Auditing**: Leverages `concurrent.futures` for fast multi-domain scanning.
- 📄 **JSON & Console Export**: Outputs formatted terminal reports and machine-readable JSON files.

---

## 📋 Audited Security Headers

| Security Header | Purpose / Risk Mitigated |
|---|---|
| **Content-Security-Policy (CSP)** | Prevents XSS, data injection, and unauthorized script execution. |
| **Strict-Transport-Security (HSTS)** | Enforces HTTPS connections and prevents SSL stripping attacks. |
| **X-Frame-Options** | Protects against Clickjacking framing attacks. |
| **X-Content-Type-Options** | Stops MIME-type sniffing (`nosniff`). |
| **Referrer-Policy** | Controls sensitive URI leakages in referrer headers. |
| **Permissions-Policy** | Restricts browser features (Camera, Geolocation, Microphone). |

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Requests**: `pip install requests`

---

## 🚀 How to Use

### 1. Execute Audit Demo
```bash
python3 main.py
```

### 2. Command Line CLI Usage
```bash
python3 main.py --url https://example.com --json report.json
```

### 3. Programmatic Usage
```python
from main import SecurityHeaderAuditor

auditor = SecurityHeaderAuditor()
report = auditor.audit_target("https://example.com")

print(f"Target: {report['target']}")
print(f"Security Grade: {report['grade']}")
print(f"Score: {report['score']}/100")
```

---

## 📊 Sample Terminal Output

```text
======================================================================
HTTP SECURITY HEADER & TLS AUDIT REPORT
======================================================================

Target: https://example.com
Grade: B
Score: 82/100

[+] Passed Headers:
  ✓ Strict-Transport-Security: max-age=31536000; includeSubDomains
  ✓ X-Frame-Options: DENY
  ✓ X-Content-Type-Options: nosniff

[-] Missing / Vulnerable Headers:
  ✗ Content-Security-Policy: Header missing (High Risk)
  ✗ Permissions-Policy: Header missing (Low Risk)

[!] TLS Configuration:
  Protocol: TLSv1.3
  Certificate Expiry: 120 days remaining
```

---

## 🛡️ Defensive Value

- **Hardening Perimeter Defense**: Ensures web applications enforce strong HTTP response policies.
- **PCI-DSS & Compliance Audit**: Verifies TLS configuration requirements for PCI-DSS compliance.
