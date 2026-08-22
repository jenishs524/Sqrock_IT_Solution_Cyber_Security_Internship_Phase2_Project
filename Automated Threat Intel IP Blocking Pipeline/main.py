#!/usr/bin/env python3
"""
Automated Threat Intel IP Blocking Pipeline
Ingest Threat Intelligence feeds and update firewall policies dynamically
"""

import json
import time
import subprocess
import ipaddress
import threading
import logging
import random
from typing import Dict, List, Set, Optional
from datetime import datetime, timezone
from dataclasses import dataclass
import redis
import os

@dataclass
class ThreatIntelFeed:
    """Threat intelligence feed configuration"""
    name: str
    url: str
    api_key: Optional[str] = None
    last_fetch: Optional[datetime] = None
    enabled: bool = True

class ThreatIntelPipeline:
    """Automated threat intelligence ingestion and IP blocking"""
    
    def __init__(self, redis_client: Optional[redis.Redis] = None, firewall_type: str = 'mock'):
        self.redis_client = redis_client
        self.firewall_type = firewall_type
        self.blocked_ips = set()
        self.intel_feeds = []
        self.blocklist_history = []
        self.malicious_ips = self._generate_mock_malicious_ips()
        self.logger = self._setup_logging()
        
        # Initialize feeds with mock data
        self._initialize_feeds()
    
    def _setup_logging(self) -> logging.Logger:
        """Setup logging"""
        logger = logging.getLogger('ThreatIntelPipeline')
        logger.setLevel(logging.INFO)
        
        console_handler = logging.StreamHandler()
        console_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        console_handler.setFormatter(console_formatter)
        logger.addHandler(console_handler)
        
        file_handler = logging.FileHandler('threat_intel.log')
        file_formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        file_handler.setFormatter(file_formatter)
        logger.addHandler(file_handler)
        
        return logger
    
    def _generate_mock_malicious_ips(self) -> Set[str]:
        """Generate mock malicious IPs for demonstration"""
        return {
            '185.130.5.253',
            '45.33.32.156',
            '104.248.0.82',
            '185.220.101.1',
            '103.253.41.5',
            '194.87.103.6',
            '91.121.151.138',
            '45.77.252.135',
            '185.181.60.15',
            '194.87.103.7',
            '185.220.101.2',
            '45.33.32.157'
        }
    
    def _initialize_feeds(self):
        """Initialize threat intelligence feeds"""
        self.intel_feeds = [
            ThreatIntelFeed(
                name='AbuseIPDB (Mock)',
                url='https://api.abuseipdb.com/api/v2/blacklist',
                enabled=True
            ),
            ThreatIntelFeed(
                name='AlienVault OTX (Mock)',
                url='https://otx.alienvault.com/api/v1/pulses/',
                enabled=True
            ),
            ThreatIntelFeed(
                name='Cisco Talos (Mock)',
                url='https://talosintelligence.com/documents/ip-blacklist',
                enabled=True
            ),
            ThreatIntelFeed(
                name='Spamhaus DROP (Mock)',
                url='https://www.spamhaus.org/drop/drop.txt',
                enabled=True
            )
        ]
    
    def add_feed(self, name: str, url: str, api_key: Optional[str] = None):
        """Add custom threat intelligence feed"""
        self.intel_feeds.append(ThreatIntelFeed(name=name, url=url, api_key=api_key))
        self.logger.info(f"Added feed: {name}")
    
    def fetch_intelligence(self) -> Dict[str, Set[str]]:
        """Fetch threat intelligence from feeds"""
        intel_data = {
            'ips': set(),
            'domains': set(),
            'urls': set(),
            'hashes': set()
        }
        
        for feed in self.intel_feeds:
            if not feed.enabled:
                continue
            
            self.logger.info(f"Fetching from feed: {feed.name}")
            
            # Use mock data instead of actual API calls
            if feed.name.startswith('AbuseIPDB'):
                # Return subset of mock IPs
                mock_ips = list(self.malicious_ips)[:8]
                intel_data['ips'].update(mock_ips)
                self.logger.info(f"Fetched {len(mock_ips)} IPs from {feed.name}")
                
            elif feed.name.startswith('AlienVault'):
                mock_ips = list(self.malicious_ips)[5:10]
                intel_data['ips'].update(mock_ips)
                self.logger.info(f"Fetched {len(mock_ips)} IPs from {feed.name}")
                
            elif feed.name.startswith('Cisco Talos'):
                mock_ips = list(self.malicious_ips)[3:9]
                intel_data['ips'].update(mock_ips)
                self.logger.info(f"Fetched {len(mock_ips)} IPs from {feed.name}")
                
            elif feed.name.startswith('Spamhaus'):
                mock_ips = list(self.malicious_ips)[7:12]
                intel_data['ips'].update(mock_ips)
                self.logger.info(f"Fetched {len(mock_ips)} IPs from {feed.name}")
            
            feed.last_fetch = datetime.now(timezone.utc)
        
        return intel_data
    
    def _parse_feed_data(self, feed_name: str, data: str) -> Dict[str, Set[str]]:
        """Parse feed-specific data formats"""
        parsed = {'ips': set(), 'domains': set(), 'urls': set(), 'hashes': set()}
        
        if feed_name.startswith('AbuseIPDB'):
            try:
                json_data = json.loads(data)
                for entry in json_data.get('data', []):
                    ip = entry.get('ipAddress')
                    if ip and self._validate_ip(ip):
                        parsed['ips'].add(ip)
            except:
                pass
                
        elif feed_name.startswith('Spamhaus'):
            for line in data.split('\n'):
                if line and not line.startswith(';'):
                    parts = line.split()
                    if len(parts) >= 2:
                        ip = parts[0]
                        if self._validate_ip(ip):
                            parsed['ips'].add(ip)
                            
        elif feed_name.startswith(('AlienVault', 'Cisco Talos')):
            try:
                json_data = json.loads(data)
                self._extract_ips_from_json(json_data, parsed['ips'])
            except:
                for line in data.split('\n'):
                    if line.strip():
                        parts = line.split()
                        for part in parts:
                            if self._validate_ip(part):
                                parsed['ips'].add(part)
        
        return parsed
    
    def _extract_ips_from_json(self, obj, ip_set):
        """Recursively extract IPs from JSON object"""
        if isinstance(obj, dict):
            for value in obj.values():
                self._extract_ips_from_json(value, ip_set)
        elif isinstance(obj, list):
            for item in obj:
                self._extract_ips_from_json(item, ip_set)
        elif isinstance(obj, str):
            if self._validate_ip(obj):
                ip_set.add(obj)
    
    def _validate_ip(self, ip: str) -> bool:
        """Validate IP address format"""
        try:
            ipaddress.ip_address(ip)
            return True
        except:
            return False
    
    def update_blocklist(self, intel_data: Dict[str, Set[str]]) -> Dict:
        """Update firewall blocklist with threat intelligence"""
        results = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'blocked_new': 0,
            'already_blocked': 0,
            'errors': 0,
            'blocked_ips': [],
            'total_ips': len(intel_data.get('ips', set()))
        }
        
        for ip in intel_data.get('ips', set()):
            if not self._validate_ip(ip):
                continue
                
            if ip not in self.blocked_ips:
                if self._block_ip(ip):
                    self.blocked_ips.add(ip)
                    results['blocked_new'] += 1
                    results['blocked_ips'].append(ip)
                    self.logger.info(f"Blocked IP: {ip}")
                else:
                    results['errors'] += 1
            else:
                results['already_blocked'] += 1
        
        # Update Redis cache if available
        if self.redis_client:
            try:
                self.redis_client.sadd('blocked_ips', *self.blocked_ips)
                self.redis_client.expire('blocked_ips', 86400)
                self.logger.info("Updated Redis cache")
            except Exception as e:
                self.logger.error(f"Redis update error: {e}")
        
        # Record history
        self.blocklist_history.append({
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'new_blocks': results['blocked_new'],
            'total_blocked': len(self.blocked_ips)
        })
        
        return results
    
    def _block_ip(self, ip: str) -> bool:
        """Block IP using firewall or mock"""
        if self.firewall_type == 'mock':
            # Mock blocking - just log it
            self.logger.info(f"[MOCK] Blocking IP: {ip}")
            return True
            
        try:
            if self.firewall_type == 'iptables':
                # Add iptables rule
                subprocess.run([
                    'sudo', 'iptables', '-A', 'INPUT', '-s', ip, '-j', 'DROP'
                ], check=True, capture_output=True)
                return True
                
            elif self.firewall_type == 'firewalld':
                subprocess.run([
                    'sudo', 'firewall-cmd', '--permanent', '--add-rich-rule',
                    f'rule family="ipv4" source address="{ip}" reject'
                ], check=True)
                subprocess.run(['sudo', 'firewall-cmd', '--reload'], check=True)
                return True
                
            elif self.firewall_type == 'ufw':
                subprocess.run([
                    'sudo', 'ufw', 'deny', 'from', ip
                ], check=True)
                return True
                
            else:
                self.logger.error(f"Unknown firewall type: {self.firewall_type}")
                return False
                
        except subprocess.CalledProcessError as e:
            self.logger.error(f"Firewall command failed: {e}")
            return False
        except Exception as e:
            self.logger.error(f"Error blocking IP {ip}: {e}")
            return False
    
    def unblock_ip(self, ip: str) -> bool:
        """Unblock an IP address"""
        if self.firewall_type == 'mock':
            self.blocked_ips.discard(ip)
            self.logger.info(f"[MOCK] Unblocked IP: {ip}")
            return True
            
        try:
            if self.firewall_type == 'iptables':
                subprocess.run([
                    'sudo', 'iptables', '-D', 'INPUT', '-s', ip, '-j', 'DROP'
                ], check=True)
                self.blocked_ips.discard(ip)
                return True
            return False
        except:
            return False
    
    def run_pipeline(self) -> Dict:
        """Run the complete threat intelligence pipeline"""
        self.logger.info("Starting threat intelligence pipeline")
        
        # Fetch intelligence
        intel_data = self.fetch_intelligence()
        
        # Update blocklist
        results = self.update_blocklist(intel_data)
        
        # Log summary
        self.logger.info(f"Pipeline complete: {results['blocked_new']} new IPs blocked")
        
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'intelligence_fetched': intel_data,
            'blocking_results': results,
            'total_blocked': len(self.blocked_ips)
        }
    
    def get_status(self) -> Dict:
        """Get current pipeline status"""
        return {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'total_blocked_ips': len(self.blocked_ips),
            'feeds_count': len(self.intel_feeds),
            'enabled_feeds': sum(1 for f in self.intel_feeds if f.enabled),
            'last_blocks': self.blocklist_history[-5:] if self.blocklist_history else []
        }
    
    def export_blocklist(self, filename: str) -> bool:
        """Export blocklist to file"""
        try:
            with open(filename, 'w') as f:
                f.write("# Threat Intelligence Blocklist\n")
                f.write(f"# Generated: {datetime.now(timezone.utc).isoformat()}\n")
                f.write(f"# Total IPs: {len(self.blocked_ips)}\n")
                f.write("#" + "="*60 + "\n\n")
                
                for ip in sorted(self.blocked_ips):
                    f.write(f"{ip}\n")
            
            self.logger.info(f"Blocklist exported to {filename}")
            return True
        except Exception as e:
            self.logger.error(f"Export failed: {e}")
            return False
    
    def generate_report(self) -> str:
        """Generate comprehensive report"""
        report = {
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'total_blocked_ips': len(self.blocked_ips),
            'blocked_ips': sorted(list(self.blocked_ips)),
            'feed_status': [
                {
                    'name': feed.name,
                    'enabled': feed.enabled,
                    'last_fetch': feed.last_fetch.isoformat() if feed.last_fetch else None
                }
                for feed in self.intel_feeds
            ],
            'history': self.blocklist_history[-10:],
            'statistics': {
                'total_fetched': len(self.malicious_ips),
                'total_blocked': len(self.blocked_ips),
                'block_rate': f"{(len(self.blocked_ips) / len(self.malicious_ips) * 100):.1f}%" if self.malicious_ips else "0%"
            }
        }
        
        return json.dumps(report, indent=2)

# Main execution
if __name__ == "__main__":
    print("=" * 70)
    print("AUTOMATED THREAT INTEL IP BLOCKING PIPELINE")
    print("=" * 70 + "\n")
    
    # Initialize pipeline with mock mode
    pipeline = ThreatIntelPipeline(firewall_type='mock')
    
    print("[*] Threat Intelligence Pipeline initialized")
    print(f"    Mode: {'MOCK' if pipeline.firewall_type == 'mock' else 'LIVE'}")
    print(f"    Feeds: {len(pipeline.intel_feeds)} configured")
    print(f"    Mock Malicious IPs: {len(pipeline.malicious_ips)}")
    print()
    
    # Run pipeline
    print("[*] Fetching threat intelligence and blocking malicious IPs...")
    results = pipeline.run_pipeline()
    
    print(f"\n[+] Pipeline Results:")
    print(f"    Total Intelligence IPs: {results['intelligence_fetched']['ips']}")
    print(f"    New IPs Blocked: {results['blocking_results']['blocked_new']}")
    print(f"    Already Blocked: {results['blocking_results']['already_blocked']}")
    print(f"    Total Blocked IPs: {results['total_blocked']}")
    
    if results['blocking_results']['blocked_ips']:
        print(f"\n[!] Blocked IPs:")
        for ip in results['blocking_results']['blocked_ips'][:10]:
            print(f"    - {ip}")
        if len(results['blocking_results']['blocked_ips']) > 10:
            print(f"    ... and {len(results['blocking_results']['blocked_ips']) - 10} more")
    
    # Get status
    status = pipeline.get_status()
    print(f"\n[+] Pipeline Status:")
    print(f"    Total Blocked: {status['total_blocked_ips']}")
    print(f"    Feeds: {status['feeds_count']} total, {status['enabled_feeds']} enabled")
    
    # Export blocklist
    pipeline.export_blocklist('blocklist.txt')
    print(f"\n[+] Blocklist exported to 'blocklist.txt'")
    
    # Generate report
    report = pipeline.generate_report()
    with open('threat_intel_report.json', 'w') as f:
        f.write(report)
    print(f"[+] Full report saved to 'threat_intel_report.json'")
    
    print(f"\n[+] Logs available in 'threat_intel.log'")
    
    # Show summary
    report_data = json.loads(report)
    print(f"\n[+] Report Summary:")
    print(f"    Total Blocked IPs: {report_data['total_blocked_ips']}")
    print(f"    Block Rate: {report_data['statistics']['block_rate']}")
    print(f"    History Entries: {len(report_data['history'])}")
    
    print("\n[+] Key Features Demonstrated:")
    print("    ✓ Automated Threat Intelligence Fetching")
    print("    ✓ IP Blocking Pipeline")
    print("    ✓ Multiple Feed Sources")
    print("    ✓ Blocklist Export")
    print("    ✓ Redis Cache Support")
    print("    ✓ Detailed Logging")
    print("    ✓ Mock Mode for Testing")
    print("    ✓ Comprehensive Reporting")