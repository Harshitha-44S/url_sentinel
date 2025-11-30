import requests
import os
from bs4 import BeautifulSoup
import time
import urllib3

# Disable SSL warnings for testing
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def check_reputation(url):
    """
    Check URL reputation using VirusTotal API
    """
    vt_api_key = os.getenv('VIRUSTOTAL_API_KEY')
    reputation_data = {}
    
    # If no API key or using placeholder, return mock data for testing
    if not vt_api_key or vt_api_key == 'your_virustotal_api_key_here':
        reputation_data['virustotal'] = {
            'malicious': 0,
            'suspicious': 0,
            'undetected': 15,
            'harmless': 5,
            'note': 'Using demo data - add real API key in .env file'
        }
        return reputation_data
    
    try:
        # Step 1: Submit URL to VirusTotal for analysis
        submit_url = "https://www.virustotal.com/api/v3/urls"
        headers = {'x-apikey': vt_api_key}
        
        # Submit the URL
        submit_response = requests.post(
            submit_url, 
            headers=headers, 
            data={'url': url},
            timeout=30
        )
        
        if submit_response.status_code == 200:
            analysis_id = submit_response.json()['data']['id']
            print(f"URL submitted. Analysis ID: {analysis_id}")
            
            # Wait a bit and get the report
            time.sleep(3)
            
            report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            report_response = requests.get(report_url, headers=headers, timeout=30)
            
            if report_response.status_code == 200:
                report_data = report_response.json()
                stats = report_data['data']['attributes']['stats']
                reputation_data['virustotal'] = {
                    'malicious': stats.get('malicious', 0),
                    'suspicious': stats.get('suspicious', 0),
                    'undetected': stats.get('undetected', 0),
                    'harmless': stats.get('harmless', 0)
                }
            else:
                reputation_data['virustotal_error'] = f"Failed to get report: {report_response.status_code}"
                
        else:
            reputation_data['virustotal_error'] = f"Failed to submit URL: {submit_response.status_code}"
            
    except Exception as e:
        reputation_data['virustotal_error'] = f"Error: {str(e)}"
    
    return reputation_data

def perform_static_analysis(url):
    """
    Perform static analysis on the webpage
    """
    static_data = {}
    
    try:
        headers = {
            'User-Agent': 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36'
        }
        
        response = requests.get(url, headers=headers, timeout=15, verify=False)
        response.raise_for_status()
        
        soup = BeautifulSoup(response.text, 'html.parser')
        
        # Check 1: Page Title
        title = soup.find('title')
        static_data['title'] = title.string.strip() if title else "No Title Found"
        
        # Check 2: Suspicious Keywords
        suspicious_keywords = [
            'login', 'verify', 'account', 'secure', 'banking', 'password', 
            'update', 'confirm', 'authenticate', 'validation', 'signin'
        ]
        
        page_text = soup.get_text().lower()
        title_text = static_data['title'].lower()
        
        found_keywords = []
        for keyword in suspicious_keywords:
            if keyword in title_text or keyword in page_text:
                found_keywords.append(keyword)
        
        static_data['suspicious_keywords_found'] = found_keywords
        
        # Check 3: Obfuscated JavaScript
        scripts = soup.find_all('script')
        obfuscated_count = 0
        
        for script in scripts:
            if script.string:
                script_content = script.string.lower()
                if any(indicator in script_content for indicator in [
                    'eval(', 'charcode', 'fromcharcode', 'escape(', 'unescape('
                ]):
                    obfuscated_count += 1
        
        static_data['obfuscated_scripts_count'] = obfuscated_count
        static_data['total_scripts'] = len(scripts)
        
        # Check 4: Forms
        forms = soup.find_all('form')
        static_data['form_count'] = len(forms)
        
        # Check for credential fields
        credential_fields = []
        for form in forms:
            inputs = form.find_all('input')
            for input_tag in inputs:
                input_type = input_tag.get('type', '').lower()
                input_name = input_tag.get('name', '').lower()
                if input_type == 'password' or 'pass' in input_name:
                    credential_fields.append('password')
                if input_type == 'text' and any(field in input_name for field in ['user', 'email']):
                    credential_fields.append('username')
        
        static_data['credential_fields_found'] = list(set(credential_fields))
        
    except Exception as e:
        static_data['error'] = f"Analysis error: {str(e)}"
    
    return static_data
# ADD TO YOUR EXISTING scanners.py FILE:

def check_ssl_certificate(url):
    """Check SSL certificate validity"""
    import ssl
    import socket
    from datetime import datetime
    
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
            'issuer': cert['issuer'],
            'subject': cert['subject']
        }
    except Exception as e:
        return {'valid': False, 'error': str(e)}

def check_headers_security(url):
    """Analyze HTTP headers for security"""
    try:
        response = requests.head(url, timeout=10, verify=False)
        headers = response.headers
        
        security_headers = {
            'https_redirect': url.startswith('https://'),
            'hsts': 'strict-transport-security' in headers,
            'xss_protection': 'x-xss-protection' in headers,
            'content_type': headers.get('content-type', ''),
            'server': headers.get('server', '')
        }
        return security_headers
    except Exception as e:
        return {'error': str(e)}

def check_domain_age(domain):
    """Check how old the domain is (older = more trustworthy)"""
    import whois
    from datetime import datetime
    
    try:
        domain_info = whois.whois(domain)
        creation_date = domain_info.creation_date
        if isinstance(creation_date, list):
            creation_date = creation_date[0]
        
        if creation_date:
            domain_age = (datetime.now() - creation_date).days
            return {'age_days': domain_age, 'creation_date': str(creation_date)}
        return {'age_days': 0, 'error': 'No creation date found'}
    except:
        return {'age_days': 0, 'error': 'WHOIS lookup failed'}