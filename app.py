from flask import Flask, request, render_template, jsonify, send_file
import scanners
import database
import advanced_scanners
import ai_scanners
import os
from dotenv import load_dotenv
import json
from datetime import datetime
import io

load_dotenv()

# Initialize database
database.init_db()

app = Flask(__name__)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/analyze', methods=['POST'])
def analyze_url():
    url = request.form['url']
    
    # Basic validation
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    print(f"🔍 Analyzing URL: {url}")
    
    report = {
        "url": url,
        "reputation": {},
        "static_analysis": {},
        "advanced_analysis": {},
        "ai_analysis": {},
        "status": "analysis_started",
        "timestamp": datetime.now().isoformat()
    }
    
    try:
        # Basic Reputation Check
        print("🛡️ Starting reputation check...")
        reputation_result = scanners.check_reputation(url)
        report['reputation'] = reputation_result if reputation_result is not None else {'error': 'Reputation check failed'}
        
        # Static Analysis
        print("📄 Starting static analysis...")
        static_result = scanners.perform_static_analysis(url)
        report['static_analysis'] = static_result if static_result is not None else {'error': 'Static analysis failed'}
        
        # Advanced Security Analysis
        print("🔬 Starting advanced analysis...")
        try:
            if '//' in url:
                domain = url.split('//')[1].split('/')[0]
            else:
                domain = url.split('/')[0]
        except Exception as e:
            print(f"⚠️ Domain extraction failed: {e}")
            domain = url

        # Safe advanced analysis with guaranteed dictionary returns
        ssl_result = advanced_scanners.check_ssl_certificate(url)
        headers_result = advanced_scanners.check_headers_security(url)
        domain_result = advanced_scanners.check_domain_reputation(domain)
        tech_result = advanced_scanners.check_technology_stack(url)
        speed_result = advanced_scanners.check_page_speed(url)
        
        report['advanced_analysis'] = {
            'ssl_certificate': ssl_result if isinstance(ssl_result, dict) else {'error': 'SSL check failed', 'grade': 'F'},
            'security_headers': headers_result if isinstance(headers_result, dict) else {'error': 'Headers check failed', 'grade': 'F', 'security_score': 0},
            'domain_reputation': domain_result if isinstance(domain_result, dict) else {'error': 'Domain check failed', 'age_grade': 'F'},
            'technology_stack': tech_result if isinstance(tech_result, dict) else {'error': 'Technology check failed'},
            'page_speed': speed_result if isinstance(speed_result, dict) else {'error': 'Speed check failed', 'grade': 'F'}
        }
        
        # AI-Powered Analysis
        print("🤖 Starting AI analysis...")
        ai_result = ai_scanners.perform_ai_analysis(url)
        report['ai_analysis'] = ai_result if ai_result is not None else {'error': 'AI analysis failed', 'success': False}
        
        # Calculate comprehensive risk score
        risk_score = calculate_comprehensive_risk_score(report)
        report['risk_score'] = risk_score
        report['risk_level'] = get_risk_level(risk_score)
        report['security_grade'] = calculate_security_grade(report)
        
        report['status'] = "analysis_complete"
        
        # Save scan to database - with proper error handling
        save_success = database.save_scan(url, risk_score, report['risk_level'], report)
        if not save_success:
            print("⚠️ Warning: Scan could not be saved to database")
        else:
            print(f"✅ Scan saved to database: {url}")
        
        print(f"✅ Analysis complete! Risk: {report['risk_level']} ({risk_score}/100)")
        
    except Exception as e:
        report['status'] = "error"
        report['error_message'] = str(e)
        print(f"❌ Error during analysis: {e}")
    
    return jsonify(report)

@app.route('/history')
def scan_history():
    """Get scan history"""
    scans = database.get_scan_history()
    stats = database.get_scan_stats()
    return jsonify({'scans': scans, 'stats': stats})

@app.route('/export/<int:scan_id>')
def export_scan(scan_id):
    """Export scan as JSON file"""
    scans = database.get_scan_history(100)
    scan_data = next((scan for scan in scans if scan['id'] == scan_id), None)
    
    if scan_data:
        # Create JSON file in memory
        json_data = json.dumps(scan_data, indent=2, ensure_ascii=False)
        filename = f"security_scan_{scan_id}_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
        
        return send_file(
            io.BytesIO(json_data.encode('utf-8')),
            as_attachment=True,
            download_name=filename,
            mimetype='application/json'
        )
    else:
        return jsonify({'error': 'Scan not found'}), 404

@app.route('/clear-history', methods=['POST'])
def clear_history():
    """Clear all scan history"""
    try:
        database.reset_database()
        return jsonify({'status': 'success', 'message': 'Scan history cleared successfully'})
    except Exception as e:
        return jsonify({'status': 'error', 'message': str(e)}), 500

@app.route('/quick-scan/<path:url>')
def quick_scan(url):
    """Quick scan endpoint for predefined URLs"""
    if not url.startswith(('http://', 'https://')):
        url = 'https://' + url
    
    # Return the URL to the frontend for analysis
    return jsonify({'url': url, 'status': 'ready_for_analysis'})

def safe_get(data, key, default=None):
    """Safely get value from dictionary that might be None"""
    if data is None:
        return default
    return data.get(key, default)

def calculate_comprehensive_risk_score(report):
    """Calculate advanced risk score from 0-100 with safe dictionary access"""
    score = 0
    
    # Reputation scoring (40%)
    reputation = safe_get(report, 'reputation', {})
    vt_data = safe_get(reputation, 'virustotal', {})
    malicious = safe_get(vt_data, 'malicious', 0)
    score += min(malicious * 8, 40)  # Max 40 points for reputation
    
    # Static analysis scoring (20%)
    static = safe_get(report, 'static_analysis', {})
    suspicious_keywords = safe_get(static, 'suspicious_keywords_found', [])
    obfuscated_scripts = safe_get(static, 'obfuscated_scripts_count', 0)
    credential_fields = safe_get(static, 'credential_fields_found', [])
    
    score += len(suspicious_keywords) * 2
    score += obfuscated_scripts * 3
    if 'password' in credential_fields:
        score += 5
    
    # Advanced analysis scoring (30%)
    advanced = safe_get(report, 'advanced_analysis', {})
    
    # SSL Certificate (10 points)
    ssl_info = safe_get(advanced, 'ssl_certificate', {})
    ssl_valid = safe_get(ssl_info, 'valid', False)
    ssl_grade = safe_get(ssl_info, 'grade', 'F')
    
    if not ssl_valid:
        score += 10
    elif ssl_grade == 'F':
        score += 8
    elif ssl_grade == 'C':
        score += 4
    
    # Security Headers (10 points)
    headers_info = safe_get(advanced, 'security_headers', {})
    security_score = safe_get(headers_info, 'security_score', 0)
    score += max(0, 10 - security_score * 2)  # Lower security score = higher risk
    
    # Domain Age (10 points)
    domain_info = safe_get(advanced, 'domain_reputation', {})
    domain_grade = safe_get(domain_info, 'age_grade', 'F')
    
    if domain_grade == 'F':
        score += 8
    elif domain_grade == 'C':
        score += 4
    
    # AI Analysis scoring (10%)
    ai_info = safe_get(report, 'ai_analysis', {})
    if safe_get(ai_info, 'success', False):
        content_analysis = safe_get(ai_info, 'content_analysis', {})
        ai_risk = safe_get(content_analysis, 'ai_risk_score', 0)
        score += min(ai_risk, 10)
    
    return min(score, 100)

def calculate_security_grade(report):
    """Calculate overall security grade A-F"""
    risk_score = safe_get(report, 'risk_score', 0)
    
    if risk_score >= 70:
        return "F"
    elif risk_score >= 50:
        return "D"
    elif risk_score >= 30:
        return "C"
    elif risk_score >= 15:
        return "B"
    else:
        return "A"

def get_risk_level(score):
    if score >= 70:
        return "Critical"
    elif score >= 50:
        return "High"
    elif score >= 30:
        return "Medium"
    elif score >= 15:
        return "Low"
    else:
        return "Very Low"

# Health check endpoint
@app.route('/health')
def health_check():
    return jsonify({
        'status': 'healthy',
        'timestamp': datetime.now().isoformat(),
        'version': '2.0.0'
    })

# API info endpoint
@app.route('/api/info')
def api_info():
    return jsonify({
        'name': 'URL Sentinel Pro',
        'version': '2.0.0',
        'description': 'Enterprise-grade URL security analysis platform',
        'features': [
            'VirusTotal integration',
            'SSL certificate analysis',
            'Security headers check',
            'Technology stack detection',
            'AI-powered threat analysis',
            'Comprehensive risk scoring'
        ]
    })

if __name__ == '__main__':
    print("🚀 Starting URL Sentinel Pro v2.0...")
    print("📍 Open http://localhost:5000 in your browser")
    print("🔧 Features: AI Analysis, Advanced Scanning, Export Functionality")
    app.run(debug=True, host='0.0.0.0', port=5000)