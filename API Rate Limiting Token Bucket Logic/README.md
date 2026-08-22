# ⚡ API Rate Limiting Token Bucket & Sliding Window Engine

An enterprise-grade, stateful API rate-limiting middleware and standalone enforcement engine written in Python. Implements both **Token Bucket** and **Sliding Window** algorithms, featuring **Redis Lua-scripted distributed rate limiting** and **Flask middleware integration**.

---

## 📌 Overview

API rate limiting protects web applications and microservices against Denial of Service (DoS) attacks, brute-force credential stuffing, and resource exhaustion. This project provides:
- **In-Memory Token Bucket Limiter**: Low-latency, thread-safe token refill logic.
- **Distributed Redis Token Bucket**: Uses Lua scripts executed atomically on Redis to track client request tokens across multiple web nodes.
- **Sliding Window Counter Limiter**: Precise time-window tracking to prevent burst requests at boundary transitions.
- **Flask Middleware**: Automated request interception returning standard HTTP `429 Too Many Requests` responses with `X-RateLimit-*` and `Retry-After` headers.

---

## ✨ Key Features

- 🪙 **Token Bucket Algorithm**: Continuous token refill based on elapsed time calculations.
- 🪟 **Sliding Window Algorithm**: Time-stamped request queue clean-up for strict rate enforcement.
- ⚡ **Redis Lua Atomic Scripting**: Prevents race conditions in distributed environments.
- 🛡️ **Flask HTTP Middleware**: Automatic injection into Flask pipelines, attaching `X-RateLimit-Limit`, `X-RateLimit-Remaining`, and `X-RateLimit-Reset` headers.
- 🔄 **Graceful Fallback**: Automatically falls back to local in-memory tracking if Redis is unreachable.

---

## 🏗️ Architecture & Workflow

```
[ Incoming HTTP Request ]
          │
          ▼
┌──────────────────────────────────────────┐
│        Flask RateLimit Middleware        │
└────────────────────┬─────────────────────┘
                     │ Extracts Client IP (X-Forwarded-For)
                     ▼
┌──────────────────────────────────────────┐
│      TokenBucket / SlidingWindow         │
│  (Redis Atomic Lua / In-Memory Lock)     │
└────────────────────┬─────────────────────┘
                     │
        ┌────────────┴────────────┐
        ▼                         ▼
 [ Tokens Available ]      [ Rate Exceeded ]
        │                         │
        ▼                         ▼
   Allow Request            Deny Request
 (HTTP 200 OK +          (HTTP 429 Too Many Requests
 RateLimit Headers)       + Retry-After Header)
```

---

## 📋 Prerequisites & Dependencies

- **Python 3.8+**
- **Flask**: Web framework for middleware demonstration.
- **Redis (Optional)**: For distributed multi-node rate limiting.

### Installation
```bash
pip install flask redis requests
```

---

## 🚀 How to Use

### 1. Run Built-in Test Suite
Execute `main.py` directly to start a local Flask instance and execute automated request tests against the rate limiters:

```bash
python3 main.py
```

### 2. Integration into Flask Application
```python
from flask import Flask, jsonify
from main import TokenBucketLimiter, RateLimitMiddleware

app = Flask(__name__)

# Initialize Token Bucket (Capacity: 50 requests, Refill: 5 tokens/sec)
limiter = TokenBucketLimiter(capacity=50, refill_rate=5.0)

# Attach Middleware
RateLimitMiddleware(app, limiter)

@app.route('/api/resource')
def get_resource():
    return jsonify({"status": "success", "data": "Protected payload"})

if __name__ == '__main__':
    app.run(port=5000)
```

---

## 📊 Sample Output

```text
======================================================================
API RATE LIMITING TOKEN BUCKET LOGIC
======================================================================

[*] Testing Token Bucket Limiter
    Request 1: ✓ (Tokens: 9.0/10)
    Request 2: ✓ (Tokens: 8.0/10)
    ...
    Request 11: ✗ (Tokens: 0.2/10)

[*] Testing endpoints with requests
    Request 1: ✓ (Status: 200)
      Remaining: 4
    Request 6: ✗ (Status: 429 - Rate Limited)
      Error: Rate limit exceeded
      Retry After: 1
```

---

## 🛡️ Defensive Value

- **DDoS & Bot Mitigation**: Prevents aggressive scraping and API flooding.
- **RFC Compliance**: Follows standard IETF draft rate-limiting headers (`Retry-After`, `X-RateLimit-*`).
- **Distributed Security**: Redis Lua scripting eliminates concurrency race conditions in auto-scaling cloud deployments.
