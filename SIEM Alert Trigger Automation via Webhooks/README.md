# 🔔 SIEM Alert Trigger & Webhook Automation Engine

An automated SIEM alert generator, payload signer, and webhook dispatcher written in Python. Converts raw security events into standardized JSON/CEF SIEM alert structures, signs payloads with **HMAC-SHA256 signatures**, and dispatches alerts asynchronously with exponential backoff retries.

---

## 📌 Overview

Security operations centers (SOCs) rely on automated alert ingestion to integrate security tools with SIEMs (Splunk, Elastic, Microsoft Sentinel) and collaboration channels (Slack, Microsoft Teams, PagerDuty).

This project provides an automated alert routing pipeline:
1. **Alert Normalization**: Standardizes alert titles, severity levels (CRITICAL, HIGH, MEDIUM, LOW), source IPs, and event metadata.
2. **HMAC Signature Authentication**: Computes SHA256 HMAC headers (`X-Signature-SHA256`) to ensure webhook receiver authenticity.
3. **Asynchronous Queue Pipeline**: Uses background worker threads to process outbound webhook dispatches without blocking security detection pipelines.
4. **Retry Mechanism**: Implements exponential backoff retries for failed HTTP webhooks.

---

## ✨ Key Features

- 🔒 **Cryptographic Payload Signing**: Signs outgoing JSON alert payloads using HMAC-SHA256.
- ⚡ **Asynchronous Queue Dispatcher**: Threaded queue architecture prevents blocking during heavy security alert bursts.
- 🔄 **Exponential Backoff**: Retries failed endpoint transmissions gracefully.
- 🔌 **Multi-Destination Support**: Ready-made templates for Webhooks, SIEM REST endpoints, and ChatOps platforms.
- 📝 **Event Audit Logs**: Complete status tracking for delivered vs. failed notifications.

---

## 🏗️ Architecture & Dispatch Workflow

```
[ Security Event Trigger ]
          │
          ▼
┌────────────────────────────────────────────────────────┐
│            SIEMWebhookIntegrator Engine                │
├────────────────────────────────────────────────────────┤
│  1. Format Alert into Standardized JSON Payload        │
│  2. Compute HMAC-SHA256 Signature Header               │
│  3. Enqueue Payload into Dispatch Worker Queue         │
└───────────────────────────┬────────────────────────────┘
                            │
                            ▼
┌────────────────────────────────────────────────────────┐
│            Asynchronous Dispatch Worker                │
│    (Handles Transmission & Exponential Backoff)        │
└───────────────────────────┬────────────────────────────┘
                            │
        ┌───────────────────┼───────────────────┐
        ▼                   ▼                   ▼
┌──────────────┐    ┌──────────────┐    ┌──────────────┐
│  Splunk /    │    │ Slack /      │    │ Custom SOC   │
│ Elastic SIEM │    │ Teams Webhook│    │ Endpoint     │
└──────────────┘    └──────────────┘    └──────────────┘
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Requests**: `pip install requests`

---

## 🚀 How to Use

### 1. Run Demonstration Test Suite
```bash
python3 main.py
```

### 2. Programmatic Python Execution
```python
from main import SIEMWebhookIntegrator, SIEMAlert

# Initialize webhook dispatcher with secret key
integrator = SIEMWebhookIntegrator(
    webhook_url="https://hooks.slack.com/services/XXX/YYY/ZZZ",
    secret_key="SuperSecretHMACKey"
)

# Create SIEM Alert
alert = SIEMAlert(
    rule_name="Unusual Admin Login Attempt",
    severity="CRITICAL",
    source_ip="198.51.100.45",
    user="root",
    description="Multiple failed SSH root logins from unknown origin."
)

# Dispatch alert
integrator.send_alert(alert)
```

---

## 📊 Sample Outbound Webhook Payload

```json
{
  "timestamp": "2026-08-22T17:05:00Z",
  "rule_name": "Unusual Admin Login Attempt",
  "severity": "CRITICAL",
  "source_ip": "198.51.100.45",
  "user": "root",
  "description": "Multiple failed SSH root logins from unknown origin.",
  "signature": "a5f8c8b... (HMAC-SHA256)"
}
```

---

## 🛡️ Defensive Value

- **Zero-Trust Webhooks**: Ensures webhook receivers reject unauthorized or tampered alert triggers.
- **SOAR Automation**: Accelerates Incident Response Mean Time To Detect (MTTD) and Respond (MTTR).
