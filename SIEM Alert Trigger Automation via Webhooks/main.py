#!/usr/bin/env python3
"""
SIEM Alert Trigger Automation via Webhooks
Automated alert generation and webhook integration
"""

import json
import time
import hashlib
import hmac
import requests
import threading
import logging
from typing import Dict, List, Optional, Any
from datetime import datetime
from dataclasses import dataclass, field
from queue import Queue

@dataclass
class SIEMAlert:
    """SIEM Alert data structure"""
    id: str
    title: str
    description: str
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW, INFO
    source_ip: str
    target_ip: str
    timestamp: str
    event_type: str
    log_data: Dict
    raw_log: str
    correlation_id: Optional[str] = None

class SIEMWebhookIntegrator:
    """SIEM alert integration with webhooks"""
    
    def __init__(self, webhook_url: Optional[str] = None):
        self.webhook_url = webhook_url
        self.alert_queue = Queue()
        self.processed_alerts = []
        self.failed_alerts = []
        self.is_running = False
        self.worker_thread = None
        
        # Webhook configurations
        self.webhook_configs = {
            'slack': {
                'url': webhook_url,
                'format': 'slack'
            },
            'teams': {
                'url': webhook_url,
                'format': 'teams'
            },
            'custom': {
                'url': webhook_url,
                'format': 'custom'
            }
        }
        
        self.logger = self._setup_logging()
        
        # Alert correlation
        self.correlation_cache = {}
        self.correlation_window = 300  # 5 minutes
    
    def _setup_logging(self) -> logging.Logger:
        logger = logging.getLogger('SIEMWebhook')
        logger.setLevel(logging.INFO)
        
        handler = logging.StreamHandler()
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        file_handler = logging.FileHandler('siem_webhook.log')
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        return logger
    
    def add_alert(self, alert_data: Dict) -> str:
        """Add a new alert to the queue"""
        alert = SIEMAlert(
            id=self._generate_alert_id(alert_data),
            title=alert_data.get('title', 'Security Alert'),
            description=alert_data.get('description', ''),
            severity=alert_data.get('severity', 'MEDIUM'),
            source_ip=alert_data.get('source_ip', 'Unknown'),
            target_ip=alert_data.get('target_ip', 'Unknown'),
            timestamp=datetime.utcnow().isoformat(),
            event_type=alert_data.get('event_type', 'security_event'),
            log_data=alert_data.get('log_data', {}),
            raw_log=alert_data.get('raw_log', '')
        )
        
        # Check for correlation
        correlated_id = self._check_correlation(alert)
        if correlated_id:
            alert.correlation_id = correlated_id
        
        self.alert_queue.put(alert)
        self.logger.info(f"Alert queued: {alert.id} - {alert.title}")
        
        return alert.id
    
    def _generate_alert_id(self, alert_data: Dict) -> str:
        """Generate unique alert ID"""
        base = f"{alert_data.get('source_ip')}:{alert_data.get('event_type')}:{time.time()}"
        return hashlib.md5(base.encode()).hexdigest()[:12]
    
    def _check_correlation(self, alert: SIEMAlert) -> Optional[str]:
        """Check if alert correlates with recent alerts"""
        key = f"{alert.source_ip}:{alert.event_type}"
        now = time.time()
        
        # Clean old correlation data
        self.correlation_cache = {
            k: v for k, v in self.correlation_cache.items()
            if now - v['timestamp'] < self.correlation_window
        }
        
        if key in self.correlation_cache:
            correlation_data = self.correlation_cache[key]
            correlation_data['count'] += 1
            
            # If multiple alerts, mark as correlated
            if correlation_data['count'] >= 3:
                return correlation_data['correlation_id']
        
        # Store new correlation
        correlation_id = hashlib.md5(f"{key}:{now}".encode()).hexdigest()[:12]
        self.correlation_cache[key] = {
            'correlation_id': correlation_id,
            'count': 1,
            'timestamp': now
        }
        
        return None
    
    def process_alerts(self, max_workers: int = 5):
        """Process alerts from the queue"""
        self.is_running = True
        
        def worker():
            while self.is_running:
                try:
                    alert = self.alert_queue.get(timeout=1)
                    self._send_alert(alert)
                    self.processed_alerts.append(alert)
                except Exception as e:
                    pass
        
        # Start worker threads
        threads = []
        for i in range(max_workers):
            thread = threading.Thread(target=worker)
            thread.daemon = True
            thread.start()
            threads.append(thread)
        
        self.logger.info(f"Alert processing started with {max_workers} workers")
    
    def _send_alert(self, alert: SIEMAlert):
        """Send alert via webhook"""
        if not self.webhook_url:
            self.logger.warning("No webhook URL configured")
            return
        
        try:
            # Determine format
            format_type = 'custom'
            for config_key, config in self.webhook_configs.items():
                if config['url'] == self.webhook_url:
                    format_type = config.get('format', 'custom')
                    break
            
            # Format payload
            payload = self._format_payload(alert, format_type)
            
            # Send webhook
            response = requests.post(
                self.webhook_url,
                json=payload,
                headers={'Content-Type': 'application/json'},
                timeout=10
            )
            
            if response.status_code in [200, 201, 202]:
                self.logger.info(f"Alert {alert.id} sent successfully")
            else:
                self.logger.error(f"Alert {alert.id} failed: {response.status_code}")
                self.failed_alerts.append(alert)
                
        except Exception as e:
            self.logger.error(f"Alert {alert.id} error: {e}")
            self.failed_alerts.append(alert)
    
    def _format_payload(self, alert: SIEMAlert, format_type: str) -> Dict:
        """Format payload based on webhook type"""
        base_payload = {
            'alert_id': alert.id,
            'title': alert.title,
            'description': alert.description,
            'severity': alert.severity,
            'source_ip': alert.source_ip,
            'target_ip': alert.target_ip,
            'timestamp': alert.timestamp,
            'event_type': alert.event_type,
            'log_data': alert.log_data,
            'raw_log': alert.raw_log
        }
        
        if format_type == 'slack':
            # Slack format
            color_map = {
                'CRITICAL': 'danger',
                'HIGH': 'warning',
                'MEDIUM': 'warning',
                'LOW': 'good',
                'INFO': '#439FE0'
            }
            
            return {
                'attachments': [{
                    'color': color_map.get(alert.severity, 'warning'),
                    'title': alert.title,
                    'text': alert.description,
                    'fields': [
                        {'title': 'Severity', 'value': alert.severity, 'short': True},
                        {'title': 'Source IP', 'value': alert.source_ip, 'short': True},
                        {'title': 'Target IP', 'value': alert.target_ip, 'short': True},
                        {'title': 'Event Type', 'value': alert.event_type, 'short': True}
                    ],
                    'footer': f"Alert ID: {alert.id}",
                    'ts': int(time.time())
                }]
            }
            
        elif format_type == 'teams':
            # Microsoft Teams format
            severity_colors = {
                'CRITICAL': 'FF0000',
                'HIGH': 'FF6600',
                'MEDIUM': 'FFAA00',
                'LOW': '00AA00',
                'INFO': '0066CC'
            }
            
            return {
                'type': 'message',
                'attachments': [{
                    'contentType': 'application/vnd.microsoft.card.adaptive',
                    'content': {
                        'type': 'AdaptiveCard',
                        'version': '1.0',
                        'body': [
                            {'type': 'TextBlock', 'text': f"🛡️ {alert.title}", 'size': 'Large'},
                            {'type': 'TextBlock', 'text': alert.description},
                            {'type': 'FactSet', 'facts': [
                                {'title': 'Severity', 'value': alert.severity},
                                {'title': 'Source IP', 'value': alert.source_ip},
                                {'title': 'Target IP', 'value': alert.target_ip},
                                {'title': 'Event Type', 'value': alert.event_type}
                            ]}
                        ]
                    }
                }]
            }
        
        else:
            # Custom format (JSON)
            return base_payload
    
    def get_alert_statistics(self) -> Dict:
        """Get alert processing statistics"""
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'total_alerts': len(self.processed_alerts) + len(self.failed_alerts),
            'processed': len(self.processed_alerts),
            'failed': len(self.failed_alerts),
            'queue_size': self.alert_queue.qsize(),
            'is_running': self.is_running,
            'webhook_url': self.webhook_url
        }
    
    def stop_processing(self):
        """Stop alert processing"""
        self.is_running = False
        self.logger.info("Alert processing stopped")
    
    def retry_failed_alerts(self):
        """Retry failed alerts"""
        alerts_to_retry = self.failed_alerts.copy()
        self.failed_alerts = []
        
        for alert in alerts_to_retry:
            self.alert_queue.put(alert)
        
        self.logger.info(f"Queued {len(alerts_to_retry)} alerts for retry")

# Main execution
if __name__ == "__main__":
    print("=" * 70)
    print("SIEM ALERT TRIGGER AUTOMATION VIA WEBHOOKS")
    print("=" * 70 + "\n")
    
    # Initialize integrator
    integrator = SIEMWebhookIntegrator(webhook_url='https://webhook.site/your-webhook-id')
    
    # Start processing
    integrator.process_alerts(max_workers=3)
    print("[*] Alert processor started")
    
    # Simulate alerts
    sample_alerts = [
        {
            'title': 'Suspicious Login Attempt',
            'description': 'Multiple failed login attempts from IP address',
            'severity': 'HIGH',
            'source_ip': '192.168.1.100',
            'target_ip': '10.0.0.5',
            'event_type': 'failed_login',
            'log_data': {'attempts': 5, 'user': 'admin'}
        },
        {
            'title': 'Brute Force Attack Detected',
            'description': 'Brute force attack pattern detected on SSH port',
            'severity': 'CRITICAL',
            'source_ip': '203.0.113.45',
            'target_ip': '10.0.0.5',
            'event_type': 'brute_force',
            'log_data': {'attempts': 150, 'port': 22}
        },
        {
            'title': 'Port Scan Detected',
            'description': 'Systematic port scanning from external source',
            'severity': 'MEDIUM',
            'source_ip': '198.51.100.78',
            'target_ip': '10.0.0.5',
            'event_type': 'port_scan',
            'log_data': {'ports_scanned': 100}
        }
    ]
    
    print("\n[*] Adding alerts to queue...")
    for alert_data in sample_alerts:
        alert_id = integrator.add_alert(alert_data)
        print(f"    Alert added: {alert_id} - {alert_data['title']}")
    
    # Wait for processing
    print("\n[*] Waiting for alerts to be processed...")
    time.sleep(3)
    
    # Get statistics
    stats = integrator.get_alert_statistics()
    print(f"\n[+] Alert Statistics:")
    print(f"    Total Alerts: {stats['total_alerts']}")
    print(f"    Processed: {stats['processed']}")
    print(f"    Failed: {stats['failed']}")
    print(f"    Queue Size: {stats['queue_size']}")
    print(f"    Webhook URL: {stats['webhook_url']}")
    
    # Stop processing
    integrator.stop_processing()
    print("\n[+] Alert processing stopped")