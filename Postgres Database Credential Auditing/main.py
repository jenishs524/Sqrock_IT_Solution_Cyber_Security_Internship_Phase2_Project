#!/usr/bin/env python3
"""
Postgres Database Credential Auditing
Automated credential testing and security configuration validation
"""

import psycopg2
import re
import json
from typing import Dict, List, Tuple, Optional
from datetime import datetime
import logging
from dataclasses import dataclass
import hashlib

@dataclass
class SecurityFinding:
    """Security finding for database audit"""
    severity: str  # CRITICAL, HIGH, MEDIUM, LOW
    category: str
    title: str
    description: str
    remediation: str

class PostgresCredentialAuditor:
    """Advanced PostgreSQL security auditor"""
    
    def __init__(self, host: str = 'localhost', port: int = 5432, database: str = 'postgres'):
        self.host = host
        self.port = port
        self.database = database
        self.connection = None
        self.findings = []
        self.logger = self._setup_logging()
    
    def _setup_logging(self) -> logging.Logger:
        logger = logging.getLogger('PostgresAuditor')
        logger.setLevel(logging.INFO)
        handler = logging.StreamHandler()
        formatter = logging.Formatter('%(asctime)s - %(levelname)s - %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
        return logger
    
    def audit_credentials(self, credential_dictionary: Dict) -> Dict:
        """
        Audit credentials against PostgreSQL database
        
        Args:
            credential_dictionary: Dictionary of username:password pairs to test
        
        Returns:
            Audit results with findings
        """
        results = {
            'timestamp': datetime.utcnow().isoformat(),
            'host': self.host,
            'database': self.database,
            'successful_attempts': [],
            'failed_attempts': [],
            'vulnerable_credentials': [],
            'security_findings': [],
            'summary': {}
        }
        
        self.logger.info(f"Starting credential audit on {self.host}:{self.port}/{self.database}")
        
        for username, password in credential_dictionary.items():
            try:
                conn = psycopg2.connect(
                    host=self.host,
                    port=self.port,
                    database=self.database,
                    user=username,
                    password=password,
                    connect_timeout=5
                )
                
                # Connection succeeded
                self.logger.warning(f"Successful login: {username}")
                
                # Check if password is weak
                if self._is_weak_password(password):
                    results['vulnerable_credentials'].append({
                        'username': username,
                        'password': password[:3] + '***',
                        'severity': 'CRITICAL',
                        'reason': 'Weak or default password'
                    })
                    
                    self.findings.append(SecurityFinding(
                        severity='CRITICAL',
                        category='weak_password',
                        title=f'Weak password for user {username}',
                        description=f'User {username} is using a weak or default password',
                        remediation='Change to a strong password with at least 12 characters, including uppercase, lowercase, numbers, and special characters'
                    ))
                
                # Check user privileges
                self._check_user_privileges(conn, username, results)
                
                # Check password expiration
                self._check_password_expiration(conn, username, results)
                
                results['successful_attempts'].append({
                    'username': username,
                    'password': password[:3] + '***'
                })
                
                conn.close()
                
            except psycopg2.OperationalError as e:
                if 'password authentication failed' in str(e):
                    results['failed_attempts'].append(username)
                    self.logger.debug(f"Failed login: {username}")
                else:
                    self.logger.error(f"Connection error for {username}: {e}")
            except Exception as e:
                self.logger.error(f"Error auditing {username}: {e}")
        
        # Perform additional security checks
        self._check_security_configuration(results)
        
        # Generate summary
        results['summary'] = {
            'total_attempts': len(credential_dictionary),
            'successful': len(results['successful_attempts']),
            'failed': len(results['failed_attempts']),
            'vulnerable': len(results['vulnerable_credentials']),
            'findings': len(self.findings)
        }
        
        return results
    
    def _is_weak_password(self, password: str) -> bool:
        """Check if password is weak or default"""
        weak_patterns = [
            r'^(password|passwd|pwd|admin|root|postgres|test|user|guest)$',
            r'^.{0,6}$',  # Too short
            r'^[a-zA-Z]+$',  # Only letters
            r'^[0-9]+$',  # Only numbers
            r'^[A-Z]+$',  # Only uppercase
            r'^[a-z]+$',  # Only lowercase
            r'^[^a-zA-Z0-9]+$',  # Only special characters
            r'^123456$', r'^qwerty$', r'^abc123$', r'^password123$'
        ]
        
        for pattern in weak_patterns:
            if re.match(pattern, password, re.IGNORECASE):
                return True
        return False
    
    def _check_user_privileges(self, conn, username: str, results: Dict):
        """Check user privileges for security issues"""
        cursor = conn.cursor()
        
        # Check if user is superuser
        cursor.execute("SELECT usesuper FROM pg_user WHERE usename = %s", (username,))
        is_superuser = cursor.fetchone()
        if is_superuser and is_superuser[0]:
            results['security_findings'].append({
                'type': 'superuser',
                'username': username,
                'severity': 'HIGH',
                'message': f'User {username} is a superuser'
            })
            self.findings.append(SecurityFinding(
                severity='HIGH',
                category='superuser',
                title=f'Superuser account: {username}',
                description=f'User {username} has superuser privileges',
                remediation='Limit superuser accounts and use role-based access control'
            ))
        
        # Check for CREATEDB privilege
        cursor.execute("SELECT usecreatedb FROM pg_user WHERE usename = %s", (username,))
        can_create_db = cursor.fetchone()
        if can_create_db and can_create_db[0]:
            results['security_findings'].append({
                'type': 'createdb',
                'username': username,
                'severity': 'MEDIUM',
                'message': f'User {username} can create databases'
            })
        
        # Check for CREATEROLE privilege
        cursor.execute("SELECT usecreaterole FROM pg_user WHERE usename = %s", (username,))
        can_create_role = cursor.fetchone()
        if can_create_role and can_create_role[0]:
            results['security_findings'].append({
                'type': 'createrole',
                'username': username,
                'severity': 'MEDIUM',
                'message': f'User {username} can create roles'
            })
    
    def _check_password_expiration(self, conn, username: str, results: Dict):
        """Check if user password has expired"""
        try:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT valuntil < NOW() 
                FROM pg_user 
                WHERE usename = %s
            """, (username,))
            result = cursor.fetchone()
            if result and result[0]:
                results['security_findings'].append({
                    'type': 'expired_password',
                    'username': username,
                    'severity': 'HIGH',
                    'message': f'Password for user {username} has expired'
                })
                self.findings.append(SecurityFinding(
                    severity='HIGH',
                    category='expired_password',
                    title=f'Expired password: {username}',
                    description=f'Password for user {username} has expired',
                    remediation='Update password or set new password expiration date'
                ))
        except:
            pass
    
    def _check_security_configuration(self, results: Dict):
        """Check PostgreSQL security configuration"""
        # This would require connecting with admin privileges
        # Placeholder for configuration checks
        pass
    
    def connect_admin(self, username: str, password: str) -> bool:
        """Establish admin connection for deeper security checks"""
        try:
            self.connection = psycopg2.connect(
                host=self.host,
                port=self.port,
                database=self.database,
                user=username,
                password=password,
                connect_timeout=5
            )
            self.logger.info(f"Connected as admin: {username}")
            return True
        except Exception as e:
            self.logger.error(f"Admin connection failed: {e}")
            return False
    
    def audit_security_configuration(self) -> Dict:
        """Audit PostgreSQL security configuration"""
        if not self.connection:
            return {'error': 'Admin connection required'}
        
        config_findings = []
        cursor = self.connection.cursor()
        
        # Check SSL configuration
        cursor.execute("SHOW ssl")
        ssl_enabled = cursor.fetchone()[0] == 'on'
        if not ssl_enabled:
            config_findings.append({
                'severity': 'CRITICAL',
                'category': 'ssl_disabled',
                'title': 'SSL Disabled',
                'description': 'SSL is not enabled, connections are unencrypted',
                'remediation': 'Enable SSL in postgresql.conf'
            })
        
        # Check password encryption
        cursor.execute("SHOW password_encryption")
        password_encryption = cursor.fetchone()[0]
        if password_encryption != 'scram-sha-256':
            config_findings.append({
                'severity': 'HIGH',
                'category': 'weak_encryption',
                'title': 'Weak Password Encryption',
                'description': f'Using {password_encryption} instead of scram-sha-256',
                'remediation': 'Set password_encryption = scram-sha-256'
            })
        
        # Check connection limit
        cursor.execute("SHOW max_connections")
        max_connections = int(cursor.fetchone()[0])
        if max_connections < 100:
            config_findings.append({
                'severity': 'MEDIUM',
                'category': 'low_connections',
                'title': 'Low Connection Limit',
                'description': f'max_connections is set to {max_connections}',
                'remediation': 'Increase max_connections to handle expected load'
            })
        
        # Check logging
        cursor.execute("SHOW log_statement")
        log_statement = cursor.fetchone()[0]
        if log_statement == 'none':
            config_findings.append({
                'severity': 'MEDIUM',
                'category': 'logging_disabled',
                'title': 'Logging Disabled',
                'description': 'Statement logging is disabled',
                'remediation': 'Set log_statement = ddl or all for security audits'
            })
        
        return {
            'timestamp': datetime.utcnow().isoformat(),
            'config_findings': config_findings,
            'ssl_enabled': ssl_enabled,
            'password_encryption': password_encryption,
            'max_connections': max_connections
        }
    
    def generate_report(self, results: Dict) -> str:
        """Generate comprehensive audit report"""
        report = {
            'audit_timestamp': datetime.utcnow().isoformat(),
            'host': self.host,
            'database': self.database,
            'findings': self.findings,
            'results': results,
            'summary': results.get('summary', {})
        }
        
        # Add recommendations
        report['recommendations'] = []
        if results.get('vulnerable_credentials'):
            report['recommendations'].append({
                'priority': 'IMMEDIATE',
                'action': 'Change all weak/default passwords immediately'
            })
        
        if any(f.severity == 'CRITICAL' for f in self.findings):
            report['recommendations'].append({
                'priority': 'IMMEDIATE',
                'action': 'Address all critical findings as high priority'
            })
        
        return json.dumps(report, indent=2)

# Main execution
if __name__ == "__main__":
    print("=" * 70)
    print("POSTGRES DATABASE CREDENTIAL AUDITING")
    print("=" * 70 + "\n")
    
    # Initialize auditor
    auditor = PostgresCredentialAuditor('localhost', 5432, 'postgres')
    
    # Test credential dictionary
    credentials = {
        'postgres': 'postgres',
        'admin': 'admin123',
        'app_user': 'SecureP@ss2026',
        'test': 'test'
    }
    
    print("[*] Auditing credentials...")
    results = auditor.audit_credentials(credentials)
    
    print(f"\n[+] Audit Results:")
    print(f"    Total Attempts: {results['summary']['total_attempts']}")
    print(f"    Successful: {results['summary']['successful']}")
    print(f"    Failed: {results['summary']['failed']}")
    print(f"    Vulnerable Credentials: {results['summary']['vulnerable']}")
    
    if results['vulnerable_credentials']:
        print("\n[!] VULNERABLE CREDENTIALS:")
        for cred in results['vulnerable_credentials']:
            print(f"    User: {cred['username']} (Severity: {cred['severity']})")
    
    if results['security_findings']:
        print("\n[!] SECURITY FINDINGS:")
        for finding in results['security_findings']:
            print(f"    {finding['type']}: {finding['message']}")
    
    # Generate report
    report = auditor.generate_report(results)
    print(f"\n[+] Full Report:\n{report}")
    
    # Save report to file
    with open('postgres_audit_report.json', 'w') as f:
        f.write(report)
    print("\n[+] Report saved to 'postgres_audit_report.json'")