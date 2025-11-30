import requests
import ssl
import socket
import whois
from datetime import datetime
import urllib3
import re
from bs4 import BeautifulSoup

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def check_ssl_certificate(url):
    """Check SSL certificate validity and security"""
    try:
        hostname = url.split('//')[1].split('/')[0]
        context = ssl.create_default_context()
        
        with socket.create_connection((hostname, 443), timeout=10) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                
        # Check certificate expiration
        expires = datetime.strptime(cert['notAfter'], '%b %d %H:%M:%S %Y %Z')
        days_until_expiry = (expires - datetime.now()).days
        
        return {
            'valid': True,
            'days_until_expiry': days_until_expiry,
            'issuer': dict(x[0] for x in cert['issuer']),
            'subject': dict(x[0] for x in cert['subject']),
            'grade': 'A' if days_until_expiry > 30 else 'C' if days_until_expiry > 0 else 'F'
        }
    except Exception as e:
        return {'valid': False, 'error': str(e), 'grade': 'F'}

def check_headers_security(url):
    """Analyze HTTP headers for security best practices"""
    try:
        response = requests.head(url, timeout=10, verify=False, allow_redirects=True)
        headers = {k.lower(): v for k, v in response.headers.items()}
        
        security_checks = {
            'https_enforced': url.startswith('https://'),
            'hsts': 'strict-transport-security' in headers,
            'xss_protection': 'x-xss-protection' in headers,
            'content_type_options': 'x-content-type-options' in headers,
            'frame_options': 'x-frame-options' in headers,
            'content_security_policy': 'content-security-policy' in headers,
            'server_info_exposed': 'server' in headers,
            'powered_by_exposed': 'x-powered-by' in headers
        }
        
        # Calculate security score
        security_score = sum(1 for check in security_checks.values() if check)
        security_checks['security_score'] = security_score
        security_checks['grade'] = 'A' if security_score >= 6 else 'B' if security_score >= 4 else 'C' if security_score >= 2 else 'F'
        
        return security_checks
    except Exception as e:
        return {'error': str(e), 'grade': 'F', 'security_score': 0}

def check_domain_reputation(domain):
    """Check domain age, registration details, and reputation indicators"""
    try:
        domain_info = whois.whois(domain)
        
        # Calculate domain age
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        domain_age = 0
        if creation_date:
            domain_age = (datetime.now() - creation_date).days
        
        # Reputation analysis
        reputation = {
            'age_days': domain_age,
            'creation_date': str(creation_date) if creation_date else 'Unknown',
            'registrar': domain_info.registrar,
            'expiration_date': str(domain_info.expiration_date),
            'age_grade': 'A' if domain_age > 365 else 'B' if domain_age > 180 else 'C' if domain_age > 30 else 'F'
        }
        
        return reputation
    except Exception as e:
        return {'error': str(e), 'age_grade': 'F'}

def check_technology_stack(url):
    """Detect technologies used by the website"""
    try:
        response = requests.get(url, timeout=10, verify=False)
        content = response.text.lower()
        headers = {k.lower(): v for k, v in response.headers.items()}
        
        technologies = {
            'cms': detect_cms(content, headers),
            'web_server': headers.get('server', 'Unknown'),
            'programming_language': detect_language(headers),
            'javascript_frameworks': detect_js_frameworks(content),
            'analytics': detect_analytics(content),
            'cookies': detect_cookies(response.cookies)
        }
        
        return technologies
    except Exception as e:
        return {'error': str(e)}

def detect_cms(content, headers):
    """Detect Content Management System"""
    cms_indicators = {
        'wordpress': ['wp-content', 'wordpress', 'wp-json'],
        'joomla': ['joomla', 'Joomla!'],
        'drupal': ['drupal', 'Drupal.settings'],
        'shopify': ['shopify', 'cdn.shopify.com'],
        'magento': ['magento', 'mage/'],
        'wix': ['wix.com', 'static.parastorage.com']
    }
    
    for cms, indicators in cms_indicators.items():
        if any(indicator.lower() in content for indicator in indicators):
            return cms
    return 'Unknown'

def detect_language(headers):
    """Detect backend programming language"""
    if 'x-powered-by' in headers:
        powered_by = headers['x-powered-by'].lower()
        if 'php' in powered_by:
            return 'PHP'
        elif 'asp.net' in powered_by:
            return 'ASP.NET'
        elif 'python' in powered_by:
            return 'Python'
        elif 'node.js' in powered_by:
            return 'Node.js'
    return 'Unknown'

def detect_js_frameworks(content):
    """Detect JavaScript frameworks"""
    frameworks = []
    if 'react' in content or 'react-dom' in content:
        frameworks.append('React')
    if 'angular' in content:
        frameworks.append('Angular')
    if 'vue' in content:
        frameworks.append('Vue')
    if 'jquery' in content:
        frameworks.append('jQuery')
    return frameworks if frameworks else ['Vanilla JS']

def detect_analytics(content):
    """Detect analytics and tracking scripts"""
    analytics = []
    if 'google-analytics' in content or 'ga.js' in content:
        analytics.append('Google Analytics')
    if 'facebook.com/tr' in content:
        analytics.append('Facebook Pixel')
    if 'googletagmanager.com' in content:
        analytics.append('Google Tag Manager')
    return analytics

def detect_cookies(cookies):
    """Analyze cookies for tracking"""
    try:
        cookie_analysis = {
            'total_cookies': len(cookies),
            'session_cookies': 0,
            'persistent_cookies': 0,
            'third_party_cookies': 0
        }
        
        for cookie in cookies:
            if cookie.expires:
                cookie_analysis['persistent_cookies'] += 1
            else:
                cookie_analysis['session_cookies'] += 1
                
            # Simple third-party detection (could be enhanced)
            if cookie.domain and not cookie.domain.startswith('.'):
                cookie_analysis['third_party_cookies'] += 1
                
        return cookie_analysis
    except Exception as e:
        return {'error': str(e)}

def check_page_speed(url):
    """Check page loading speed and performance"""
    try:
        import time
        start_time = time.time()
        
        response = requests.get(url, timeout=15, verify=False, allow_redirects=True)
        load_time = time.time() - start_time
        
        # Analyze performance based on load time
        if load_time < 2.0:
            speed_rating = "Excellent"
            grade = "A"
        elif load_time < 4.0:
            speed_rating = "Good" 
            grade = "B"
        elif load_time < 6.0:
            speed_rating = "Average"
            grade = "C"
        else:
            speed_rating = "Poor"
            grade = "F"
        
        # Additional performance metrics
        page_size = len(response.content) / 1024  # KB
        status_code = response.status_code
        
        return {
            'load_time_seconds': round(load_time, 2),
            'speed_rating': speed_rating,
            'grade': grade,
            'page_size_kb': round(page_size, 2),
            'status_code': status_code,
            'success': True
        }
        
    except requests.exceptions.Timeout:
        return {
            'load_time_seconds': None,
            'speed_rating': "Timeout",
            'grade': "F",
            'page_size_kb': 0,
            'status_code': None,
            'success': False,
            'error': 'Request timed out'
        }
    except Exception as e:
        return {
            'load_time_seconds': None,
            'speed_rating': "Failed",
            'grade': "F", 
            'page_size_kb': 0,
            'status_code': None,
            'success': False,
            'error': str(e)
        }