#!/usr/bin/env python3
"""
HTTP Security Header Analysis
Advanced header analysis with scoring, recommendations, and compliance mapping
"""

import requests
import ssl
import socket
import json
import argparse
from datetime import datetime, timezone
from urllib.parse import urlparse
from typing import Dict, List, Tuple, Optional
import concurrent.futures

class SecurityHeaderAuditor:
    """
    Advanced HTTP security header auditor with compliance scoring
    and detailed remediation recommendations.
    """
    
    def __init__(self, timeout: int = 10, verify_ssl: bool = True):
        self.timeout = timeout
        self.verify_ssl = verify_ssl
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'SecurityAuditor/2.0 (Compliance Scanner)'
        })
        
        # Security header specifications with compliance levels
        self.header_specs = {
            'Strict-Transport-Security': {
                'critical': True,
                'required': True,
                'weight': 10,
                'description': 'Enforces HTTPS-only connections',
                'recommendations': [
                    'Set max-age to at least 31536000 (1 year)',
                    'Include includeSubDomains directive',
                    'Consider adding preload for HSTS preloading'
                ]
            },
            'Content-Security-Policy': {
                'critical': True,
                'required': True,
                'weight': 10,
                'description': 'Prevents XSS and data injection attacks',
                'recommendations': [
                    'Define explicit resource origins (default-src)',
                    'Restrict script-src to trusted sources',
                    'Use nonce or hash for inline scripts',
                    'Avoid unsafe-inline and unsafe-eval'
                ]
            },
            'X-Frame-Options': {
                'critical': True,
                'required': True,
                'weight': 8,
                'description': 'Prevents clickjacking attacks',
                'recommendations': [
                    'Use DENY for maximum protection',
                    'Use SAMEORIGIN if same-domain framing is required'
                ]
            },
            'X-Content-Type-Options': {
                'critical': True,
                'required': True,
                'weight': 7,
                'description': 'Prevents MIME type sniffing',
                'recommendations': [
                    'Set to "nosniff" to prevent MIME type confusion attacks'
                ]
            },
            'Referrer-Policy': {
                'critical': False,
                'required': True,
                'weight': 5,
                'description': 'Controls referrer information in requests',
                'recommendations': [
                    'Use "strict-origin-when-cross-origin" as a balanced default',
                    'Avoid "unsafe-url" in production'
                ]
            },
            'Permissions-Policy': {
                'critical': False,
                'required': False,
                'weight': 4,
                'description': 'Controls browser features and APIs',
                'recommendations': [
                    'Restrict geolocation, microphone, camera features',
                    'Set appropriate policies for your application'
                ]
            },
            'X-XSS-Protection': {
                'critical': False,
                'required': False,
                'weight': 3,
                'description': 'Legacy XSS protection (modern apps use CSP)',
                'recommendations': [
                    'Set to "1; mode=block" for older browsers',
                    'Note: This header is being deprecated'
                ]
            }
        }
        
        # Compliance frameworks mapping
        self.compliance_frameworks = {
            'OWASP ASVS': self._check_owasp_asvs,
            'PCI DSS': self._check_pci_dss,
            'GDPR': self._check_gdpr,
            'HIPAA': self._check_hipaa
        }
    
    def audit_url(self, url: str, follow_redirects: bool = True) -> Dict:
        """
        Perform comprehensive security header audit for a given URL
        """
        result = {
            'url': url,
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'headers_found': {},
            'missing_headers': [],
            'critical_vulnerabilities': [],
            'compliance_score': 0,
            'compliance_status': {},
            'recommendations': [],
            'risk_level': 'UNKNOWN',
            'ssl_info': {}
        }
        
        try:
            # Perform request with optional redirect following
            response = self.session.get(
                url,
                timeout=self.timeout,
                verify=self.verify_ssl,
                allow_redirects=follow_redirects
            )
            
            result['status_code'] = response.status_code
            result['response_headers'] = dict(response.headers)
            
            # Analyze SSL/TLS if HTTPS
            if urlparse(url).scheme == 'https':
                result['ssl_info'] = self._analyze_ssl(url)
            
            # Evaluate each security header
            score = 0
            for header_name, spec in self.header_specs.items():
                if header_name in response.headers:
                    header_value = response.headers[header_name]
                    result['headers_found'][header_name] = header_value
                    
                    # Weighted scoring
                    if spec.get('required', True):
                        score += spec.get('weight', 5)
                    
                else:
                    result['missing_headers'].append(header_name)
                    if spec.get('critical', False):
                        result['critical_vulnerabilities'].append({
                            'header': header_name,
                            'issue': 'Missing critical security header',
                            'severity': 'HIGH'
                        })
                    
                    # Add recommendation for missing header
                    result['recommendations'].append({
                        'header': header_name,
                        'action': 'Add security header',
                        'details': spec.get('description', ''),
                        'recommendations': spec.get('recommendations', [])
                    })
            
            # Calculate compliance score (percentage of required headers present)
            required_headers = [h for h, s in self.header_specs.items() if s.get('required', True)]
            present_required = [h for h in required_headers if h in response.headers]
            result['compliance_score'] = (len(present_required) / len(required_headers)) * 100
            
            # Determine risk level
            if len(result['critical_vulnerabilities']) > 0:
                result['risk_level'] = 'CRITICAL'
            elif len(result['missing_headers']) > len(required_headers) * 0.3:
                result['risk_level'] = 'HIGH'
            elif len(result['missing_headers']) > 0:
                result['risk_level'] = 'MEDIUM'
            else:
                result['risk_level'] = 'LOW'
            
            # Run compliance checks
            for framework, check_func in self.compliance_frameworks.items():
                result['compliance_status'][framework] = check_func(result)
            
            # Generate overall recommendations
            result['recommendations'].extend(self._generate_overall_recommendations(result))
            
        except requests.exceptions.SSLError:
            result['error'] = 'SSL Certificate verification failed'
            result['risk_level'] = 'CRITICAL'
        except requests.exceptions.Timeout:
            result['error'] = 'Request timeout'
        except requests.exceptions.ConnectionError:
            result['error'] = 'Connection failed'
        except Exception as e:
            result['error'] = str(e)
        
        return result
    
    def _analyze_ssl(self, url: str) -> Dict:
        """Analyze SSL/TLS configuration"""
        ssl_info = {
            'certificate_valid': False,
            'protocol_version': 'Unknown',
            'cipher_suite': 'Unknown',
            'issuer': 'Unknown',
            'valid_until': 'Unknown'
        }
        
        try:
            hostname = urlparse(url).hostname
            port = urlparse(url).port or 443
            
            context = ssl.create_default_context()
            with socket.create_connection((hostname, port), timeout=10) as sock:
                with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                    ssl_info['protocol_version'] = ssock.version()
                    ssl_info['cipher_suite'] = ssock.cipher()[0]
                    cert = ssock.getpeercert()
                    ssl_info['certificate_valid'] = True
                    ssl_info['issuer'] = dict(x[0] for x in cert['issuer'])
                    ssl_info['valid_until'] = cert['notAfter']
        except Exception:
            pass
        
        return ssl_info
    
    def _check_owasp_asvs(self, result: Dict) -> Dict:
        """Check compliance with OWASP ASVS"""
        required_headers = ['Strict-Transport-Security', 'Content-Security-Policy', 
                           'X-Frame-Options', 'X-Content-Type-Options']
        missing = [h for h in required_headers if h in result.get('missing_headers', [])]
        
        return {
            'compliant': len(missing) == 0,
            'level': 'L2' if len(missing) <= 1 else 'L1',
            'issues': missing,
            'details': f'Missing {len(missing)} required headers for ASVS L2 compliance'
        }
    
    def _check_pci_dss(self, result: Dict) -> Dict:
        """Check compliance with PCI DSS requirements"""
        critical_headers = ['Strict-Transport-Security', 'Content-Security-Policy']
        missing = [h for h in critical_headers if h in result.get('missing_headers', [])]
        
        return {
            'compliant': len(missing) == 0,
            'issues': missing,
            'details': 'PCI DSS compliance requires strong security headers'
        }
    
    def _check_gdpr(self, result: Dict) -> Dict:
        """Check GDPR compliance aspects"""
        return {
            'compliant': result.get('compliance_score', 0) >= 50,
            'details': f"Compliance score: {result.get('compliance_score', 0):.1f}%"
        }
    
    def _check_hipaa(self, result: Dict) -> Dict:
        """Check HIPAA compliance"""
        return {
            'compliant': result.get('risk_level', 'HIGH') not in ['CRITICAL', 'HIGH'],
            'risk_level': result.get('risk_level', 'UNKNOWN'),
            'details': 'HIPAA requires adequate security measures including security headers'
        }
    
    def _generate_overall_recommendations(self, result: Dict) -> List[Dict]:
        """Generate comprehensive recommendations"""
        recommendations = []
        
        if result.get('error'):
            recommendations.append({
                'severity': 'HIGH',
                'type': 'infrastructure',
                'description': f'Connectivity issue: {result["error"]}',
                'action': 'Ensure the target is accessible and properly configured'
            })
        
        if result.get('risk_level') in ['CRITICAL', 'HIGH']:
            recommendations.append({
                'severity': 'CRITICAL',
                'type': 'security_headers',
                'description': 'High risk identified in security headers configuration',
                'action': 'Immediately implement missing critical security headers'
            })
        
        if result.get('headers_found', {}).get('Content-Security-Policy'):
            csp = result['headers_found']['Content-Security-Policy']
            if "'unsafe-inline'" in csp:
                recommendations.append({
                    'severity': 'MEDIUM',
                    'type': 'csp',
                    'description': 'CSP allows unsafe-inline scripts',
                    'action': 'Replace unsafe-inline with nonce or hash-based policy'
                })
            
            if "'unsafe-eval'" in csp:
                recommendations.append({
                    'severity': 'MEDIUM',
                    'type': 'csp',
                    'description': 'CSP allows unsafe-eval',
                    'action': 'Remove unsafe-eval from CSP policy'
                })
        
        return recommendations
    
    def scan_multiple_urls(self, urls: List[str], max_workers: int = 5) -> Dict:
        """Scan multiple URLs concurrently"""
        results = {}
        
        with concurrent.futures.ThreadPoolExecutor(max_workers=max_workers) as executor:
            future_to_url = {executor.submit(self.audit_url, url): url for url in urls}
            
            for future in concurrent.futures.as_completed(future_to_url):
                url = future_to_url[future]
                try:
                    results[url] = future.result()
                except Exception as e:
                    results[url] = {'url': url, 'error': str(e)}
        
        return results
    
    def generate_report(self, results: Dict) -> str:
        """Generate a detailed HTML/JSON report"""
        report = {
            'generated': datetime.now(timezone.utc).isoformat(),
            'total_urls': len(results),
            'results': results,
            'summary': {
                'average_score': 0,
                'risk_distribution': {'LOW': 0, 'MEDIUM': 0, 'HIGH': 0, 'CRITICAL': 0}
            }
        }
        
        # Calculate summary statistics
        scores = []
        for url, result in results.items():
            if 'compliance_score' in result:
                scores.append(result['compliance_score'])
                risk = result.get('risk_level', 'UNKNOWN')
                if risk in report['summary']['risk_distribution']:
                    report['summary']['risk_distribution'][risk] += 1
        
        if scores:
            report['summary']['average_score'] = sum(scores) / len(scores)
        
        return json.dumps(report, indent=2)

# Main execution
def main():
    # If arguments provided, use them
    if len(sys.argv) > 1:
        parser = argparse.ArgumentParser(description='HTTP Security Header Auditor')
        parser.add_argument('urls', nargs='+', help='URLs to audit')
        parser.add_argument('--output', '-o', help='Output file for JSON report')
        parser.add_argument('--workers', '-w', type=int, default=5, help='Number of concurrent workers')
        args = parser.parse_args()
        
        auditor = SecurityHeaderAuditor()
        results = auditor.scan_multiple_urls(args.urls, max_workers=args.workers)
        report = auditor.generate_report(results)
        
        if args.output:
            with open(args.output, 'w') as f:
                f.write(report)
            print(f"[+] Report saved to {args.output}")
        else:
            print(report)
        
        # Print summary
        print("\n[+] Scan Summary:")
        for url, result in results.items():
            risk = result.get('risk_level', 'UNKNOWN')
            score = result.get('compliance_score', 0)
            print(f"    {url}: Risk={risk}, Compliance={score:.1f}%")
    
    else:
        # No arguments - run demo mode
        print("=" * 70)
        print("HTTP SECURITY HEADER ANALYSIS")
        print("=" * 70 + "\n")
        
        auditor = SecurityHeaderAuditor()
        
        # Test URLs (you can replace these with your targets)
        test_urls = [
            'https://google.com',
            'https://github.com',
            'https://python.org',
            'http://localhost:8000'  # Local test
        ]
        
        print("[*] Testing HTTP Security Header Analysis")
        print("[*] Scanning URLs...")
        print()
        
        results = auditor.scan_multiple_urls(test_urls, max_workers=3)
        
        # Print results
        print("[+] Security Header Analysis Results:\n")
        
        for url, result in results.items():
            print(f"[*] URL: {url}")
            print(f"    Status Code: {result.get('status_code', 'N/A')}")
            print(f"    Risk Level: {result.get('risk_level', 'UNKNOWN')}")
            print(f"    Compliance Score: {result.get('compliance_score', 0):.1f}%")
            
            if result.get('headers_found'):
                print(f"    Headers Found:")
                for header, value in result['headers_found'].items():
                    print(f"        ✓ {header}: {value[:50]}...")
            
            if result.get('missing_headers'):
                print(f"    Missing Headers:")
                for header in result['missing_headers']:
                    print(f"        ✗ {header}")
            
            if result.get('critical_vulnerabilities'):
                print(f"    CRITICAL VULNERABILITIES:")
                for vuln in result['critical_vulnerabilities']:
                    print(f"        ! {vuln['header']}: {vuln['issue']}")
            
            if result.get('recommendations'):
                print(f"    Recommendations:")
                for rec in result['recommendations'][:3]:
                    if isinstance(rec, dict):
                        print(f"        → {rec.get('action', rec.get('header', ''))}")
            
            print("-" * 50)
        
        # Generate full report
        report = auditor.generate_report(results)
        
        # Save report
        with open('header_analysis_report.json', 'w') as f:
            f.write(report)
        
        print(f"\n[+] Full report saved to 'header_analysis_report.json'")
        print(f"[+] Summary: Scanned {len(results)} URLs")
        
        # Print summary stats
        risk_counts = {}
        scores = []
        for result in results.values():
            risk = result.get('risk_level', 'UNKNOWN')
            risk_counts[risk] = risk_counts.get(risk, 0) + 1
            if 'compliance_score' in result:
                scores.append(result['compliance_score'])
        
        print(f"\n[+] Risk Distribution:")
        for risk, count in risk_counts.items():
            print(f"    {risk}: {count}")
        
        if scores:
            avg_score = sum(scores) / len(scores)
            print(f"\n[+] Average Compliance Score: {avg_score:.1f}%")
        
        print("\n[+] Key Features Demonstrated:")
        print("    ✓ Security Header Detection")
        print("    ✓ Compliance Scoring")
        print("    ✓ Risk Assessment")
        print("    ✓ SSL/TLS Analysis")
        print("    ✓ Compliance Framework Mapping")
        print("    ✓ Remediation Recommendations")
        print("    ✓ Report Generation")

if __name__ == "__main__":
    import sys
    main()