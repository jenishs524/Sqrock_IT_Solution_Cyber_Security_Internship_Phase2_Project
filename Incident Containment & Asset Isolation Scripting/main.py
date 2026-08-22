#!/usr/bin/env python3
"""
Incident Containment & Asset Isolation Scripting
Automated incident response with host isolation and containment
"""

import json
import time
import subprocess
import socket
import os
import logging
from typing import Dict, List, Optional, Set
from datetime import datetime
from dataclasses import dataclass, field
import threading
import ipaddress
import paramiko
from concurrent.futures import ThreadPoolExecutor

@dataclass
class IncidentEvent:
    """Incident event data structure"""
    id: str
    timestamp: str
    incident_type: str  # ransomware, data_exfiltration, unauthorized_access, malware
    source_ip: str
    target_ip: str
    severity: str
    description: str
    status: str = 'active'  # active, contained, resolved
    isolation_actions: List[str] = field(default_factory=list)

class IncidentContainmentManager:
    """Automated incident containment and asset isolation"""
    
    def __init__(self):
        self.incidents = []
        self.isolated_assets = set()
        self.isolation_history = []
        self.lock = threading.Lock()
        
        # Configuration
        self.isolation_methods = {
            'network': self._isolate_network,
            'firewall': self._isolate_firewall,
            'endpoint': self._isolate_endpoint,
            'container': self._isolate_container
        }
        
        self.logger = self._setup_logging()
        
        # SSH connections cache
        self.ssh_connections = {}
    
    def _setup_logging(self) -> logging.Logger:
        logger = logging.getLogger('IncidentContainment')
        logger.setLevel(logging.INFO)
        
        handler = logging.StreamHandler()
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        
        file_handler = logging.FileHandler('incident_containment.log')
        file_handler.setFormatter(formatter)
        logger.addHandler(file_handler)
        
        return logger
    
    def create_incident(self, incident_data: Dict) -> str:
        """Create a new incident"""
        incident = IncidentEvent(
            id=self._generate_incident_id(incident_data),
            timestamp=datetime.utcnow().isoformat(),
            incident_type=incident_data.get('incident_type', 'unknown'),
            source_ip=incident_data.get('source_ip', ''),
            target_ip=incident_data.get('target_ip', ''),
            severity=incident_data.get('severity', 'MEDIUM'),
            description=incident_data.get('description', ''),
            status='active'
        )
        
        with self.lock:
            self.incidents.append(incident)
        
        self.logger.warning(f"Incident created: {incident.id} - {incident.incident_type}")
        return incident.id
    
    def _generate_incident_id(self, incident_data: Dict) -> str:
        """Generate unique incident ID"""
        import hashlib
        base = f"{incident_data.get('source_ip')}:{incident_data.get('target_ip')}:{time.time()}"
        return f"INC-{hashlib.md5(base.encode()).hexdigest()[:8].upper()}"
    
    def contain_incident(self, incident_id: str, isolation_level: str = 'full') -> Dict:
        """Contain incident with specified isolation level"""
        incident = None
        for inc in self.incidents:
            if inc.id == incident_id:
                incident = inc
                break
        
        if not incident:
            return {'error': f'Incident {incident_id} not found'}
        
        if incident.status != 'active':
            return {'error': f'Incident {incident_id} is already {incident.status}'}
        
        results = {
            'incident_id': incident_id,
            'timestamp': datetime.utcnow().isoformat(),
            'isolation_level': isolation_level,
            'actions_taken': [],
            'success': False
        }
        
        # Determine assets to isolate
        assets_to_isolate = []
        if incident.source_ip:
            assets_to_isolate.append(incident.source_ip)
        if incident.target_ip:
            assets_to_isolate.append(incident.target_ip)
        
        if not assets_to_isolate:
            return {'error': 'No assets to isolate'}
        
        # Apply isolation methods
        isolation_methods = self._get_isolation_methods(isolation_level)
        
        for asset in assets_to_isolate:
            for method in isolation_methods:
                if method in self.isolation_methods:
                    try:
                        result = self.isolation_methods[method](asset)
                        results['actions_taken'].append({
                            'asset': asset,
                            'method': method,
                            'result': result
                        })
                        if result.get('success'):
                            self.isolated_assets.add(asset)
                            incident.isolation_actions.append(f"{method}: {asset}")
                    except Exception as e:
                        self.logger.error(f"Isolation error for {asset}: {e}")
                        results['actions_taken'].append({
                            'asset': asset,
                            'method': method,
                            'error': str(e)
                        })
        
        # Update incident status
        if results['actions_taken']:
            incident.status = 'contained'
            results['success'] = True
        
        # Record history
        self.isolation_history.append(results)
        self.logger.info(f"Incident {incident_id} containment complete")
        
        return results
    
    def _get_isolation_methods(self, isolation_level: str) -> List[str]:
        """Get isolation methods based on level"""
        if isolation_level == 'full':
            return ['network', 'firewall', 'endpoint']
        elif isolation_level == 'network_only':
            return ['network']
        elif isolation_level == 'endpoint_only':
            return ['endpoint']
        elif isolation_level == 'container_only':
            return ['container']
        else:
            return ['network', 'firewall']
    
    def _isolate_network(self, asset_ip: str) -> Dict:
        """Isolate asset at network level using iptables"""
        result = {'success': False, 'method': 'network', 'asset': asset_ip}
        
        try:
            # Check if IP is valid
            ipaddress.ip_address(asset_ip)
            
            # Block inbound traffic
            subprocess.run([
                'sudo', 'iptables', '-A', 'INPUT', '-s', asset_ip, '-j', 'DROP'
            ], check=True, capture_output=True)
            
            # Block outbound traffic
            subprocess.run([
                'sudo', 'iptables', '-A', 'OUTPUT', '-d', asset_ip, '-j', 'DROP'
            ], check=True, capture_output=True)
            
            # Block forwarding
            subprocess.run([
                'sudo', 'iptables', '-A', 'FORWARD', '-s', asset_ip, '-j', 'DROP'
            ], check=True, capture_output=True)
            
            result['success'] = True
            result['message'] = f"Network isolation applied for {asset_ip}"
            self.logger.info(f"Network isolated: {asset_ip}")
            
        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"Network isolation failed for {asset_ip}: {e}")
        
        return result
    
    def _isolate_firewall(self, asset_ip: str) -> Dict:
        """Isolate asset using firewall rules"""
        result = {'success': False, 'method': 'firewall', 'asset': asset_ip}
        
        try:
            # Check for firewalld
            try:
                subprocess.run(['which', 'firewall-cmd'], check=True, capture_output=True)
                # Use firewalld
                subprocess.run([
                    'sudo', 'firewall-cmd', '--permanent', '--add-rich-rule',
                    f'rule family="ipv4" source address="{asset_ip}" reject'
                ], check=True)
                subprocess.run(['sudo', 'firewall-cmd', '--reload'], check=True)
                
                result['success'] = True
                result['message'] = f"Firewall isolation applied for {asset_ip}"
                self.logger.info(f"Firewall isolated: {asset_ip}")
                return result
            except:
                pass
            
            # Check for ufw
            try:
                subprocess.run(['which', 'ufw'], check=True, capture_output=True)
                subprocess.run(['sudo', 'ufw', 'deny', 'from', asset_ip], check=True)
                
                result['success'] = True
                result['message'] = f"UFW isolation applied for {asset_ip}"
                self.logger.info(f"UFW isolated: {asset_ip}")
                return result
            except:
                pass
            
            # Fallback: iptables
            return self._isolate_network(asset_ip)
            
        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"Firewall isolation failed for {asset_ip}: {e}")
        
        return result
    
    def _isolate_endpoint(self, asset_ip: str) -> Dict:
        """Isolate endpoint by killing processes and disabling network interfaces"""
        result = {'success': False, 'method': 'endpoint', 'asset': asset_ip}
        
        try:
            # SSH to endpoint and execute isolation commands
            ssh_result = self._ssh_execute(asset_ip, [
                'sudo systemctl stop sshd',
                'sudo systemctl stop network',
                'sudo systemctl stop docker',
                'sudo pkill -9 -u $(whoami)',
                'sudo ip link set lo down'
            ])
            
            if ssh_result.get('success'):
                result['success'] = True
                result['message'] = f"Endpoint isolation applied for {asset_ip}"
                self.logger.info(f"Endpoint isolated: {asset_ip}")
            else:
                result['error'] = ssh_result.get('error', 'SSH execution failed')
            
        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"Endpoint isolation failed for {asset_ip}: {e}")
        
        return result
    
    def _isolate_container(self, asset_id: str) -> Dict:
        """Isolate container by stopping and network isolation"""
        result = {'success': False, 'method': 'container', 'asset': asset_id}
        
        try:
            # Stop container
            subprocess.run(['docker', 'stop', asset_id], check=True, capture_output=True)
            
            # Network isolation
            subprocess.run(['docker', 'network', 'disconnect', 'bridge', asset_id], 
                         check=True, capture_output=True)
            
            result['success'] = True
            result['message'] = f"Container isolation applied for {asset_id}"
            self.logger.info(f"Container isolated: {asset_id}")
            
        except subprocess.CalledProcessError as e:
            result['error'] = f"Command failed: {e.stderr.decode() if e.stderr else str(e)}"
        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"Container isolation failed for {asset_id}: {e}")
        
        return result
    
    def _ssh_execute(self, host: str, commands: List[str]) -> Dict:
        """Execute commands via SSH"""
        result = {'success': False, 'host': host}
        
        try:
            ssh = paramiko.SSHClient()
            ssh.set_missing_host_key_policy(paramiko.AutoAddPolicy())
            
            # Try to connect with key authentication
            ssh.connect(host, timeout=10, connect_timeout=10)
            
            for command in commands:
                stdin, stdout, stderr = ssh.exec_command(command)
                stdout.channel.recv_exit_status()
                if stdout.channel.recv_exit_status() != 0:
                    result['error'] = stderr.read().decode()
                    return result
            
            ssh.close()
            result['success'] = True
            
        except paramiko.AuthenticationException:
            result['error'] = "Authentication failed"
        except paramiko.SSHException as e:
            result['error'] = f"SSH error: {e}"
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def restore_asset(self, asset_ip: str) -> Dict:
        """Restore isolated asset"""
        result = {
            'asset': asset_ip,
            'success': False,
            'timestamp': datetime.utcnow().isoformat()
        }
        
        if asset_ip not in self.isolated_assets:
            result['error'] = 'Asset is not isolated'
            return result
        
        try:
            # Remove iptables rules
            subprocess.run([
                'sudo', 'iptables', '-D', 'INPUT', '-s', asset_ip, '-j', 'DROP'
            ], check=False)
            subprocess.run([
                'sudo', 'iptables', '-D', 'OUTPUT', '-d', asset_ip, '-j', 'DROP'
            ], check=False)
            subprocess.run([
                'sudo', 'iptables', '-D', 'FORWARD', '-s', asset_ip, '-j', 'DROP'
            ], check=False)
            
            # Restore firewalld rules
            try:
                subprocess.run([
                    'sudo', 'firewall-cmd', '--permanent', '--remove-rich-rule',
                    f'rule family="ipv4" source address="{asset_ip}" reject'
                ], check=False)
                subprocess.run(['sudo', 'firewall-cmd', '--reload'], check=False)
            except:
                pass
            
            self.isolated_assets.discard(asset_ip)
            result['success'] = True
            result['message'] = f"Asset {asset_ip} restored"
            self.logger.info(f"Asset restored: {asset_ip}")
            
        except Exception as e:
            result['error'] = str(e)
            self.logger.error(f"Restore failed for {asset_ip}: {e}")
        
        return result
    
    def generate_incident_report(self) -> Dict:
        """Generate incident response report"""
        active_incidents = [i for i in self.incidents if i.status == 'active']
        contained_incidents = [i for i in self.incidents if i.status == 'contained']
        
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'total_incidents': len(self.incidents),
            'active_incidents': len(active_incidents),
            'contained_incidents': len(contained_incidents),
            'isolated_assets': list(self.isolated_assets),
            'incidents': [
                {
                    'id': i.id,
                    'type': i.incident_type,
                    'severity': i.severity,
                    'status': i.status,
                    'source_ip': i.source_ip,
                    'target_ip': i.target_ip,
                    'description': i.description,
                    'timestamp': i.timestamp,
                    'isolation_actions': i.isolation_actions
                }
                for i in self.incidents[-10:]  # Last 10 incidents
            ],
            'isolation_history': self.isolation_history[-10:]
        }

# Main execution
if __name__ == "__main__":
    print("=" * 70)
    print("INCIDENT CONTAINMENT & ASSET ISOLATION SCRIPTING")
    print("=" * 70 + "\n")
    
    # Initialize incident manager
    manager = IncidentContainmentManager()
    
    print("[*] Incident Containment Manager initialized")
    
    # Create incidents
    incidents = [
        {
            'incident_type': 'ransomware',
            'source_ip': '10.0.0.50',
            'target_ip': '10.0.0.100',
            'severity': 'CRITICAL',
            'description': 'Ransomware encryption activity detected'
        },
        {
            'incident_type': 'data_exfiltration',
            'source_ip': '192.168.1.200',
            'target_ip': '203.0.113.45',
            'severity': 'HIGH',
            'description': 'Large data transfer to external IP'
        },
        {
            'incident_type': 'unauthorized_access',
            'source_ip': '198.51.100.78',
            'target_ip': '10.0.0.5',
            'severity': 'HIGH',
            'description': 'Unauthorized SSH access detected'
        }
    ]
    
    print("\n[*] Creating incidents...")
    for incident_data in incidents:
        incident_id = manager.create_incident(incident_data)
        print(f"    Created: {incident_id} - {incident_data['incident_type']}")
    
    # Simulate incident response
    print("\n[*] Simulating incident containment...")
    
    # Get first incident ID
    if manager.incidents:
        incident_id = manager.incidents[0].id
        print(f"\n    Containing incident: {incident_id}")
        
        # Full containment
        result = manager.contain_incident(incident_id, isolation_level='full')
        
        print(f"    Containment Status: {result['success']}")
        print(f"    Actions Taken: {len(result.get('actions_taken', []))}")
        
        for action in result.get('actions_taken', []):
            status = "✅" if action.get('result', {}).get('success') else "❌"
            print(f"        {status} {action['method']}: {action['asset']}")
    
    # Generate report
    report = manager.generate_incident_report()
    print(f"\n[+] Incident Report:")
    print(f"    Total Incidents: {report['total_incidents']}")
    print(f"    Active: {report['active_incidents']}")
    print(f"    Contained: {report['contained_incidents']}")
    print(f"    Isolated Assets: {len(report['isolated_assets'])}")
    
    # Save report
    with open('incident_containment_report.json', 'w') as f:
        json.dump(report, f, indent=2)
    
    print(f"\n[+] Report saved to 'incident_containment_report.json'")
    print(f"[+] Logs available in 'incident_containment.log'")