import sqlite3
import os

print("🔍 Database Debug Information:")
print(f"Database file exists: {os.path.exists('scans.db')}")

if os.path.exists('scans.db'):
    try:
        conn = sqlite3.connect('scans.db')
        cursor = conn.cursor()
        
        # Check table info
        cursor.execute("PRAGMA table_info(scans)")
        columns = cursor.fetchall()
        print("Table columns:")
        for col in columns:
            print(f"  - {col[1]} ({col[2]})")
        
        # Check row count
        cursor.execute("SELECT COUNT(*) FROM scans")
        row_count = cursor.fetchone()[0]
        print(f"Total scans: {row_count}")
        
        conn.close()
        
    except Exception as e:
        print(f"❌ Database error: {e}")
else:
    print("No database file found. Run your app to create one.")