#!/usr/bin/env python3
"""
Advanced Web Directory Discovery & Fuzzing
"""

import requests
import threading
import queue
from concurrent.futures import ThreadPoolExecutor
from urllib.parse import urljoin
from typing import List, Dict, Set
import time
from dataclasses import dataclass
import json
import random

@dataclass
class DirectoryDiscoveryResult:
    path: str
    status_code: int
    content_length: int
    content_type: str
    is_directory: bool
    response_time: float

class AdvancedDirectoryScanner:
    def __init__(self, base_url: str, max_threads: int = 50, timeout: int = 5):
        self.base_url = base_url.rstrip('/')
        self.max_threads = max_threads
        self.timeout = timeout
        self.session = requests.Session()
        self.session.headers.update({
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        })
        self.results: List[DirectoryDiscoveryResult] = []
        self.visited: Set[str] = set()
        
        # Wordlists organized by category
        self.wordlists = {
            'admin': ['admin', 'administrator', 'dashboard', 'panel', 'manage', 'control'],
            'backup': ['backup', 'bak', 'old', 'backup.zip', 'backup.tar.gz', 'backup.sql'],
            'config': ['config', 'configuration', 'settings', 'application.ini', 'config.php', '.env'],
            'api': ['api', 'api/v1', 'api/v2', 'rest', 'graphql', 'swagger', 'docs'],
            'common': ['index', 'home', 'about', 'contact', 'login', 'register', 'logout'],
            'dev': ['.git', '.svn', '.hg', 'node_modules', 'vendor', 'tests', 'src'],
            'upload': ['upload', 'uploads', 'images', 'media', 'files', 'static', 'assets'],
            'system': ['system', 'tmp', 'temp', 'logs', 'debug', 'info', 'status']
        }
        
        # Common response filters
        self.filters = {
            'ignore_status': [404, 503],
            'ignore_content_types': ['image/'],
            'min_content_length': 0,
            'max_content_length': 1000000
        }

    def discover_directory(self, wordlist: List[str] = None) -> List[DirectoryDiscoveryResult]:
        """Discover directories using provided wordlist or combined default"""
        if wordlist is None:
            # Combine all wordlists with weighted distribution
            wordlist = []
            for category, words in self.wordlists.items():
                weight = len(words)
                wordlist.extend(words * weight)
            wordlist = list(set(wordlist))  # Deduplicate
        
        # Add common extensions
        extensions = ['', '/', '.html', '.php', '.aspx', '.jsp', '.json', '.xml']
        final_wordlist = []
        for word in wordlist:
            for ext in extensions:
                final_wordlist.append(f"{word}{ext}")
        
        # Shuffle for natural distribution
        random.shuffle(final_wordlist)
        
        print(f"[*] Starting directory discovery with {len(final_wordlist)} paths")
        
        # Use thread pool for concurrent scanning
        with ThreadPoolExecutor(max_workers=self.max_threads) as executor:
            futures = {executor.submit(self._check_path, path): path 
                      for path in final_wordlist}
            
            for future in futures:
                try:
                    result = future.result()
                    if result:
                        self.results.append(result)
                except Exception as e:
                    continue
        
        # Sort results by status code and path
        self.results.sort(key=lambda x: (x.status_code, x.path))
        return self.results
    
    def _check_path(self, path: str) -> DirectoryDiscoveryResult:
        """Check a single path for existence"""
        url = urljoin(self.base_url + '/', path)
        
        if url in self.visited:
            return None
        
        self.visited.add(url)
        
        try:
            start_time = time.time()
            response = self.session.get(url, timeout=self.timeout, allow_redirects=False)
            response_time = time.time() - start_time
            
            # Apply filters
            if response.status_code in self.filters['ignore_status']:
                return None
            
            content_type = response.headers.get('Content-Type', '')
            if any(ignore in content_type for ignore in self.filters['ignore_content_types']):
                return None
            
            content_length = len(response.content)
            if (content_length < self.filters['min_content_length'] or 
                content_length > self.filters['max_content_length']):
                return None
            
            # Determine if it's a directory
            is_directory = response.headers.get('Content-Type', '').startswith('text/html') and (
                path.endswith('/') or response.status_code in [301, 302]
            )
            
            return DirectoryDiscoveryResult(
                path=path,
                status_code=response.status_code,
                content_length=content_length,
                content_type=content_type.split(';')[0],
                is_directory=is_directory,
                response_time=response_time
            )
            
        except (requests.RequestException, ConnectionError, TimeoutError):
            return None
    
    def advanced_fuzzing(self, pattern: str, variables: List[str] = None):
        """Advanced fuzzing with variable substitution"""
        results = []
        
        if variables is None:
            variables = ['1', '2', '3', 'test', 'admin', 'root', 'backup']
        
        for var in variables:
            path = pattern.replace('{VAR}', var)
            result = self._check_path(path)
            if result:
                results.append(result)
        
        return results
    
    def detect_technology(self) -> Dict:
        """Attempt to detect server technology"""
        tech = {}
        
        # Send multiple probes
        probes = {
            'index': self._check_path('index.html'),
            'php': self._check_path('index.php'),
            'asp': self._check_path('index.asp'),
            'jsp': self._check_path('index.jsp'),
            'json': self._check_path('api.json'),
            'xml': self._check_path('api.xml'),
            'env': self._check_path('.env'),
            'git': self._check_path('.git/config')
        }
        
        for name, probe in probes.items():
            if probe:
                if probe.status_code == 200:
                    if name == 'php':
                        tech['server_side'] = 'PHP'
                    elif name == 'asp':
                        tech['server_side'] = 'ASP.NET'
                    elif name == 'jsp':
                        tech['server_side'] = 'Java/JSP'
                    elif name == 'git':
                        tech['source_control'] = 'Git'
                    elif name == 'env':
                        tech['config_exposed'] = True
        
        # Check server headers
        try:
            response = self.session.get(self.base_url, timeout=self.timeout)
            server = response.headers.get('Server', '')
            if server:
                tech['server'] = server
            
            x_powered_by = response.headers.get('X-Powered-By', '')
            if x_powered_by:
                tech['technology'] = x_powered_by
                
        except:
            pass
        
        return tech
    
    def generate_report(self) -> Dict:
        """Generate comprehensive discovery report"""
        found_paths = [r for r in self.results if r.status_code in [200, 301, 302, 401, 403]]
        
        report = {
            'base_url': self.base_url,
            'total_scanned': len(self.visited),
            'found_count': len(found_paths),
            'discoveries': [],
            'technology_detected': self.detect_technology(),
            'security_recommendations': []
        }
        
        # Categorize findings
        for result in found_paths:
            report['discoveries'].append({
                'path': result.path,
                'status': result.status_code,
                'content_type': result.content_type,
                'is_directory': result.is_directory
            })
        
        # Generate recommendations
        if self._check_path('.env'):
            report['security_recommendations'].append({
                'severity': 'CRITICAL',
                'message': '.env file exposed! Contains sensitive configuration',
                'action': 'Restrict access to .env files immediately'
            })
        
        if self._check_path('.git/config'):
            report['security_recommendations'].append({
                'severity': 'HIGH',
                'message': 'Git repository exposed!',
                'action': 'Remove .git directory from production'
            })
        
        if any(r for r in self.results if 'admin' in r.path):
            report['security_recommendations'].append({
                'severity': 'MEDIUM',
                'message': 'Admin interface discovered',
                'action': 'Implement strong authentication and access control'
            })
        
        if any(r for r in self.results if r.path.endswith('.sql') or 'backup' in r.path):
            report['security_recommendations'].append({
                'severity': 'HIGH',
                'message': 'Backup files detected',
                'action': 'Remove backup files from web root'
            })
        
        return report

# Usage
def main():
    scanner = AdvancedDirectoryScanner('http://localhost:5000')
    
    print("[*] Starting advanced directory discovery...")
    results = scanner.discover_directory()
    
    # Generate and display report
    report = scanner.generate_report()
    
    print("\n[+] Discovery Summary:")
    print(f"    Base URL: {report['base_url']}")
    print(f"    Found: {report['found_count']} directories/files")
    print(f"    Technology detected: {json.dumps(report['technology_detected'], indent=2)}")
    
    print("\n[+] Found Paths:")
    for discovery in report['discoveries']:
        status = discovery['status']
        status_symbol = '✓' if status == 200 else '🔒' if status == 403 else '🔄'
        print(f"    {status_symbol} {discovery['path']} ({status})")
    
    print("\n[+] Security Recommendations:")
    for rec in report['security_recommendations']:
        print(f"    [{rec['severity']}] {rec['message']}")
        print(f"    Action: {rec['action']}\n")

if __name__ == "__main__":
    main()