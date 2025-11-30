import sqlite3
import json
from datetime import datetime

DATABASE_NAME = 'url_scans.db'

def init_db():
    """Initialize the database"""
    conn = sqlite3.connect(DATABASE_NAME)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            risk_score INTEGER NOT NULL,
            risk_level TEXT NOT NULL,
            security_grade TEXT NOT NULL,
            report_data TEXT NOT NULL,
            timestamp DATETIME DEFAULT CURRENT_TIMESTAMP
        )
    ''')
    conn.commit()
    conn.close()
    print("✅ Database initialized successfully")

def save_scan(url, risk_score, risk_level, report_data):
    """Save scan results to database"""
    try:
        conn = sqlite3.connect(DATABASE_NAME)
        cursor = conn.cursor()
        
        # Convert report_data to JSON string
        report_json = json.dumps(report_data)
        
        cursor.execute('''
            INSERT INTO scans (url, risk_score, risk_level, security_grade, report_data)
            VALUES (?, ?, ?, ?, ?)
        ''', (url, risk_score, risk_level, report_data.get('security_grade', 'F'), report_json))
        
        conn.commit()
        conn.close()
        print(f"✅ Scan saved to database: {url} (Risk: {risk_score})")
        return True
    except Exception as e:
        print(f"❌ Error saving scan: {e}")
        return False

def get_scan_history(limit=50):
    """Get scan history from database"""
    try:
        conn = sqlite3.connect(DATABASE_NAME)
        cursor = conn.cursor()
        cursor.execute('''
            SELECT id, url, risk_score, risk_level, security_grade, timestamp 
            FROM scans 
            ORDER BY timestamp DESC 
            LIMIT ?
        ''', (limit,))
        scans = cursor.fetchall()
        conn.close()
        
        scan_list = [{
            'id': scan[0],
            'url': scan[1],
            'risk_score': scan[2],
            'risk_level': scan[3],
            'security_grade': scan[4],
            'timestamp': scan[5]
        } for scan in scans]
        
        print(f"✅ Retrieved {len(scan_list)} scans from database")
        return scan_list
    except Exception as e:
        print(f"❌ Error getting scan history: {e}")
        return []

def get_scan_stats():
    """Get scan statistics"""
    try:
        conn = sqlite3.connect(DATABASE_NAME)
        cursor = conn.cursor()
        
        # Total scans
        cursor.execute('SELECT COUNT(*) FROM scans')
        total_scans = cursor.fetchone()[0] or 0
        
        # Average risk score
        cursor.execute('SELECT AVG(risk_score) FROM scans')
        avg_result = cursor.fetchone()[0]
        avg_risk_score = round(avg_result, 1) if avg_result is not None else 0
        
        # Critical risks
        cursor.execute('SELECT COUNT(*) FROM scans WHERE risk_level = "Critical"')
        critical_risk = cursor.fetchone()[0] or 0
        
        # High risks
        cursor.execute('SELECT COUNT(*) FROM scans WHERE risk_level = "High"')
        high_risk = cursor.fetchone()[0] or 0
        
        conn.close()
        
        stats = {
            'total_scans': total_scans,
            'avg_risk_score': avg_risk_score,
            'critical_risk': critical_risk,
            'high_risk': high_risk
        }
        
        print(f"✅ Database stats: {stats}")
        return stats
    except Exception as e:
        print(f"❌ Error getting scan stats: {e}")
        return {
            'total_scans': 0,
            'avg_risk_score': 0,
            'critical_risk': 0,
            'high_risk': 0
        }

def reset_database():
    """Clear all scan history from the database"""
    try:
        conn = sqlite3.connect(DATABASE_NAME)
        cursor = conn.cursor()
        cursor.execute('DELETE FROM scans')
        conn.commit()
        conn.close()
        print("✅ Database cleared successfully")
        return True
    except Exception as e:
        print(f"❌ Error resetting database: {e}")
        return False