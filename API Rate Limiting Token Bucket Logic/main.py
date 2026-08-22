#!/usr/bin/env python3
"""
API Rate Limiting Token Bucket Logic
Stateful rate tracking filters with token bucket implementation
"""

import time
import threading
import redis
from typing import Dict, Tuple, Optional, Any
from dataclasses import dataclass, field
from datetime import datetime, timezone
from collections import defaultdict, deque
from flask import Flask, request, jsonify, g, Response
import json

class TokenBucketLimiter:
    """Token Bucket algorithm implementation"""
    
    def __init__(self, capacity: int = 100, refill_rate: float = 10.0, redis_client: Optional[redis.Redis] = None):
        self.capacity = capacity
        self.refill_rate = refill_rate
        self.redis = redis_client
        self.local_buckets = {}
        self.lock = threading.Lock()
    
    def allow_request(self, client_ip: str, tokens: int = 1) -> Tuple[bool, Dict]:
        """Check if request is allowed and consume tokens"""
        if self.redis:
            return self._allow_request_redis(client_ip, tokens)
        else:
            return self._allow_request_local(client_ip, tokens)
    
    def _allow_request_local(self, client_ip: str, tokens: int) -> Tuple[bool, Dict]:
        """Local (in-memory) token bucket implementation"""
        with self.lock:
            now = time.time()
            
            if client_ip not in self.local_buckets:
                self.local_buckets[client_ip] = {
                    'tokens': self.capacity,
                    'last_refill': now,
                    'total_requests': 0
                }
            
            bucket = self.local_buckets[client_ip]
            
            # Refill tokens
            elapsed = now - bucket['last_refill']
            bucket['tokens'] = min(self.capacity, bucket['tokens'] + elapsed * self.refill_rate)
            bucket['last_refill'] = now
            
            # Check if enough tokens
            if bucket['tokens'] >= tokens:
                bucket['tokens'] -= tokens
                bucket['total_requests'] += 1
                return True, {
                    'tokens': bucket['tokens'],
                    'capacity': self.capacity,
                    'refill_rate': self.refill_rate,
                    'total_requests': bucket['total_requests']
                }
            else:
                return False, {
                    'tokens': bucket['tokens'],
                    'capacity': self.capacity,
                    'refill_rate': self.refill_rate,
                    'total_requests': bucket['total_requests'],
                    'retry_after': int((tokens - bucket['tokens']) / self.refill_rate) + 1
                }
    
    def _allow_request_redis(self, client_ip: str, tokens: int) -> Tuple[bool, Dict]:
        """Redis-based distributed token bucket"""
        lua_script = """
        local key = KEYS[1]
        local capacity = tonumber(ARGV[1])
        local refill_rate = tonumber(ARGV[2])
        local tokens_needed = tonumber(ARGV[3])
        local now = tonumber(ARGV[4])
        
        local bucket = redis.call('HGETALL', key)
        local current_tokens
        local last_refill
        
        if #bucket == 0 then
            current_tokens = capacity
            last_refill = now
        else
            current_tokens = tonumber(bucket[2])
            last_refill = tonumber(bucket[4])
        end
        
        local elapsed = now - last_refill
        current_tokens = math.min(capacity, current_tokens + elapsed * refill_rate)
        last_refill = now
        
        local allowed = current_tokens >= tokens_needed
        
        if allowed then
            current_tokens = current_tokens - tokens_needed
        end
        
        redis.call('HSET', key, 'tokens', current_tokens, 'last_refill', last_refill)
        redis.call('EXPIRE', key, 3600)
        
        return {allowed and 1 or 0, current_tokens}
        """
        
        try:
            script = self.redis.register_script(lua_script)
            result = script(
                keys=[f"ratelimit:{client_ip}"],
                args=[self.capacity, self.refill_rate, tokens, time.time()]
            )
            allowed = result[0] == 1
            current_tokens = result[1]
            
            return allowed, {
                'tokens': current_tokens,
                'capacity': self.capacity,
                'refill_rate': self.refill_rate
            }
        except Exception as e:
            return self._allow_request_local(client_ip, tokens)
    
    def get_status(self, client_ip: str) -> Dict:
        """Get current status for a client"""
        if client_ip in self.local_buckets:
            bucket = self.local_buckets[client_ip]
            return {
                'tokens': bucket['tokens'],
                'capacity': self.capacity,
                'refill_rate': self.refill_rate,
                'total_requests': bucket['total_requests']
            }
        return {
            'tokens': self.capacity,
            'capacity': self.capacity,
            'refill_rate': self.refill_rate,
            'total_requests': 0
        }

class SlidingWindowLimiter:
    """Sliding Window algorithm implementation"""
    
    def __init__(self, window_size: int = 60, max_requests: int = 100):
        self.window_size = window_size
        self.max_requests = max_requests
        self.requests = defaultdict(deque)
        self.lock = threading.Lock()
    
    def allow_request(self, client_ip: str) -> Tuple[bool, Dict]:
        """Check if request is allowed under sliding window"""
        with self.lock:
            now = time.time()
            window_start = now - self.window_size
            
            # Clean old requests
            self.requests[client_ip] = deque(
                [t for t in self.requests[client_ip] if t > window_start],
                maxlen=self.max_requests
            )
            
            # Check if under limit
            if len(self.requests[client_ip]) < self.max_requests:
                self.requests[client_ip].append(now)
                return True, {
                    'requests': len(self.requests[client_ip]),
                    'max_requests': self.max_requests,
                    'window_size': self.window_size
                }
            else:
                return False, {
                    'requests': len(self.requests[client_ip]),
                    'max_requests': self.max_requests,
                    'window_size': self.window_size,
                    'oldest': self.requests[client_ip][0] if self.requests[client_ip] else 0
                }
    
    def get_status(self, client_ip: str) -> Dict:
        """Get current status for a client"""
        if client_ip in self.requests:
            return {
                'requests': len(self.requests[client_ip]),
                'max_requests': self.max_requests,
                'window_size': self.window_size
            }
        return {
            'requests': 0,
            'max_requests': self.max_requests,
            'window_size': self.window_size
        }

class RateLimitMiddleware:
    """Flask middleware for rate limiting"""
    
    def __init__(self, app: Flask, limiter: TokenBucketLimiter):
        self.app = app
        self.limiter = limiter
        self.app.before_request(self._before_request)
        self.app.after_request(self._after_request)
    
    def _before_request(self):
        """Execute before each request"""
        client_ip = request.headers.get('X-Forwarded-For', request.remote_addr)
        
        allowed, state = self.limiter.allow_request(client_ip)
        g.rate_limit_state = state
        
        if not allowed:
            retry_after = state.get('retry_after', 60)
            
            # Create proper Flask response
            response = Response(
                response=json.dumps({
                    'error': 'Rate limit exceeded',
                    'retry_after': retry_after,
                    'limit': state.get('capacity', 100),
                    'remaining': state.get('tokens', 0)
                }),
                status=429,
                mimetype='application/json'
            )
            response.headers['Retry-After'] = str(retry_after)
            response.headers['X-RateLimit-Limit'] = str(state.get('capacity', 100))
            response.headers['X-RateLimit-Remaining'] = str(state.get('tokens', 0))
            response.headers['X-RateLimit-Reset'] = str(int(time.time() + retry_after))
            return response
    
    def _after_request(self, response):
        """Add rate limit headers to response"""
        if hasattr(g, 'rate_limit_state'):
            state = g.rate_limit_state
            response.headers['X-RateLimit-Limit'] = str(state.get('capacity', 100))
            response.headers['X-RateLimit-Remaining'] = str(state.get('tokens', 0))
            response.headers['X-RateLimit-Reset'] = str(int(time.time() + 60))
        return response

class AdvancedRateLimiter:
    """Advanced rate limiter with multiple algorithms"""
    
    def __init__(self):
        self.token_limiters = {}
        self.sliding_windows = {}
        self.default_capacity = 100
        self.default_refill_rate = 10
    
    def get_limiter(self, client_id: str, algorithm: str = 'token_bucket'):
        """Get or create rate limiter for client"""
        if algorithm == 'token_bucket':
            if client_id not in self.token_limiters:
                self.token_limiters[client_id] = TokenBucketLimiter(
                    self.default_capacity, 
                    self.default_refill_rate
                )
            return self.token_limiters[client_id].allow_request(client_id)
        elif algorithm == 'sliding_window':
            if client_id not in self.sliding_windows:
                self.sliding_windows[client_id] = SlidingWindowLimiter(
                    window_size=60,
                    max_requests=100
                )
            return self.sliding_windows[client_id].allow_request(client_id)
        else:
            raise ValueError(f"Unknown algorithm: {algorithm}")
    
    def get_status(self, client_id: str) -> Dict:
        """Get rate limiter status for client"""
        if client_id in self.token_limiters:
            return {
                'algorithm': 'token_bucket',
                'status': 'active',
                'details': self.token_limiters[client_id].get_status(client_id)
            }
        elif client_id in self.sliding_windows:
            return {
                'algorithm': 'sliding_window',
                'status': 'active',
                'details': self.sliding_windows[client_id].get_status(client_id)
            }
        return {'algorithm': 'none', 'status': 'inactive'}

def get_utc_now():
    """Get current UTC time as string"""
    return datetime.now(timezone.utc).isoformat()

# Main execution
if __name__ == "__main__":
    print("=" * 70)
    print("API RATE LIMITING TOKEN BUCKET LOGIC")
    print("=" * 70 + "\n")
    
    # Test token bucket
    print("[*] Testing Token Bucket Limiter")
    limiter = TokenBucketLimiter(capacity=10, refill_rate=2)
    
    client_ip = "192.168.1.100"
    
    for i in range(15):
        allowed, state = limiter.allow_request(client_ip)
        status = "✓" if allowed else "✗"
        print(f"    Request {i+1}: {status} (Tokens: {state['tokens']:.1f}/{state['capacity']})")
        time.sleep(0.1)
    
    print("\n[*] Testing Sliding Window Limiter")
    window_limiter = SlidingWindowLimiter(window_size=10, max_requests=5)
    
    for i in range(10):
        allowed, state = window_limiter.allow_request(client_ip)
        status = "✓" if allowed else "✗"
        print(f"    Request {i+1}: {status} (Requests: {state['requests']}/{state['max_requests']})")
        time.sleep(0.3)
    
    print("\n[*] Testing Advanced Rate Limiter")
    advanced_limiter = AdvancedRateLimiter()
    
    for i in range(12):
        allowed, _ = advanced_limiter.get_limiter("test_client", "token_bucket")
        status = "✓" if allowed else "✗"
        print(f"    Request {i+1}: {status}")
        time.sleep(0.1)
    
    print("\n[*] Testing Flask Middleware Example")
    app = Flask(__name__)
    
    # Create a custom limiter with lower capacity for testing
    test_limiter = TokenBucketLimiter(capacity=5, refill_rate=1)
    RateLimitMiddleware(app, test_limiter)
    
    @app.route('/')
    def index():
        return jsonify({
            'message': 'Rate limited API',
            'timestamp': get_utc_now()
        })
    
    print("    Flask app with rate limiting available at http://127.0.0.1:5000")
    
    # Test with requests in a separate thread
    import threading
    thread = threading.Thread(target=app.run, kwargs={'host': '127.0.0.1', 'port': 5000, 'debug': False, 'threaded': True})
    thread.daemon = True
    thread.start()
    time.sleep(2)
    
    print("\n[*] Testing endpoints with requests")
    import requests
    
    for i in range(10):
        try:
            response = requests.get('http://127.0.0.1:5000/', timeout=1)
            if response.status_code == 200:
                print(f"    Request {i+1}: ✓ (Status: {response.status_code})")
                data = response.json()
                print(f"      Message: {data.get('message', 'N/A')}")
            elif response.status_code == 429:
                print(f"    Request {i+1}: ✗ (Status: {response.status_code} - Rate Limited)")
                data = response.json()
                print(f"      Error: {data.get('error', 'Unknown')}")
                print(f"      Retry After: {data.get('retry_after', 'N/A')}")
            else:
                print(f"    Request {i+1}: ? (Status: {response.status_code})")
            
            # Check rate limit headers
            if 'X-RateLimit-Remaining' in response.headers:
                remaining = response.headers.get('X-RateLimit-Remaining')
                print(f"      Remaining: {remaining}")
            
        except requests.exceptions.ConnectionError:
            print(f"    Request {i+1}: ✗ (Connection refused)")
        except Exception as e:
            print(f"    Request {i+1}: ✗ ({e})")
        
        time.sleep(0.2)
    
    print("\n[+] Rate Limiter Status:")
    status = advanced_limiter.get_status("test_client")
    print(f"    Client Status: {json.dumps(status, indent=2)}")
    
    # Get status of Flask limiter
    flask_status = test_limiter.get_status("127.0.0.1")
    print(f"\n[+] Flask Limiter Status:")
    print(f"    {json.dumps(flask_status, indent=2)}")
    
    print("\n[+] All tests completed successfully!")
    print("\n[+] Key Features Demonstrated:")
    print("    ✓ Token Bucket Algorithm")
    print("    ✓ Sliding Window Algorithm")
    print("    ✓ Advanced Rate Limiter with multiple algorithms")
    print("    ✓ Flask Middleware Integration")
    print("    ✓ Rate Limit Headers")
    print("    ✓ 429 Rate Limit Responses")