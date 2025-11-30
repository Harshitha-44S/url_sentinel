import requests
import re
import json
from bs4 import BeautifulSoup
import urllib3
from datetime import datetime

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

class AISecurityAnalyzer:
    def __init__(self):
        self.suspicious_patterns = {
            'phishing_keywords': [
                'verify', 'secure', 'login', 'account', 'banking', 'password',
                'update', 'confirm', 'authenticate', 'validation', 'urgent',
                'important', 'security', 'alert', 'suspended', 'limited'
            ],
            'suspicious_tlds': ['.tk', '.ml', '.ga', '.cf', '.xyz', '.top'],
            'fake_brands': ['paypa1', 'g00gle', 'faceb00k', 'micr0soft', 'app1e']
        }
    
    def analyze_content_ai(self, url, html_content):
        """AI-powered content analysis for phishing detection"""
        soup = BeautifulSoup(html_content, 'html.parser')
        text_content = soup.get_text().lower()
        
        analysis = {
            'phishing_indicators': [],
            'trust_indicators': [],
            'ai_risk_score': 0,
            'content_analysis': {}
        }
        
        # Check for phishing indicators
        phishing_score = 0
        
        # Keyword analysis
        found_keywords = []
        for keyword in self.suspicious_patterns['phishing_keywords']:
            if keyword in text_content:
                found_keywords.append(keyword)
                phishing_score += 2
        
        # Brand impersonation detection
        for fake_brand in self.suspicious_patterns['fake_brands']:
            if fake_brand in text_content:
                phishing_score += 10
                analysis['phishing_indicators'].append(f'Brand impersonation: {fake_brand}')
        
        # Form analysis
        forms = soup.find_all('form')
        login_forms = 0
        for form in forms:
            inputs = form.find_all('input')
            has_password = any(input_tag.get('type') == 'password' for input_tag in inputs)
            if has_password:
                login_forms += 1
        
        if login_forms > 0:
            phishing_score += 5
            analysis['phishing_indicators'].append(f'Found {login_forms} login form(s)')
        
        # Trust indicators
        if 'https://' in url:
            analysis['trust_indicators'].append('Uses HTTPS')
            phishing_score -= 5
        
        if len(text_content) > 1000:
            analysis['trust_indicators'].append('Substantial content')
            phishing_score -= 3
        
        analysis['content_analysis'] = {
            'found_keywords': found_keywords,
            'login_forms_count': login_forms,
            'text_length': len(text_content),
            'phishing_score': max(0, min(phishing_score, 100))
        }
        
        analysis['ai_risk_score'] = phishing_score
        
        return analysis
    
    def analyze_url_structure(self, url):
        """Analyze URL structure for suspicious patterns"""
        suspicious_elements = 0
        
        # Check URL length
        if len(url) > 75:
            suspicious_elements += 1
        
        # Check for IP address
        ip_pattern = r'\d+\.\d+\.\d+\.\d+'
        if re.search(ip_pattern, url):
            suspicious_elements += 2
        
        # Check for excessive subdomains
        subdomains = url.split('//')[-1].split('/')[0].split('.')
        if len(subdomains) > 3:
            suspicious_elements += 1
        
        # Check for suspicious TLDs
        domain = url.split('//')[-1].split('/')[0]
        for tld in self.suspicious_patterns['suspicious_tlds']:
            if domain.endswith(tld):
                suspicious_elements += 3
        
        return {
            'suspicious_elements': suspicious_elements,
            'url_length': len(url),
            'has_ip_address': bool(re.search(ip_pattern, url)),
            'subdomain_count': len(subdomains) - 1
        }

def perform_ai_analysis(url):
    """Perform comprehensive AI-powered security analysis"""
    analyzer = AISecurityAnalyzer()
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        response = requests.get(url, headers=headers, timeout=15, verify=False)
        response.raise_for_status()
        
        # Perform AI analysis
        content_analysis = analyzer.analyze_content_ai(url, response.text)
        url_analysis = analyzer.analyze_url_structure(url)
        
        return {
            'success': True,
            'content_analysis': content_analysis,
            'url_analysis': url_analysis,
            'ai_risk_level': calculate_ai_risk_level(content_analysis['ai_risk_score'])
        }
        
    except Exception as e:
        return {
            'success': False,
            'error': str(e)
        }

def calculate_ai_risk_level(score):
    if score >= 20:
        return "High"
    elif score >= 10:
        return "Medium"
    elif score >= 5:
        return "Low"
    else:
        return "Very Low"