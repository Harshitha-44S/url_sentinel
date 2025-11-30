import sqlite3
import os

def fix_database():
    if not os.path.exists('scans.db'):
        print("❌ scans.db file not found!")
        return
    
    conn = sqlite3.connect('scans.db')
    cursor = conn.cursor()
    
    print("🔧 Fixing database schema...")
    
    # Check current columns
    cursor.execute("PRAGMA table_info(scans)")
    columns = [column[1] for column in cursor.fetchall()]
    print(f"Current columns: {columns}")
    
    # Add missing security_grade column if needed
    if 'security_grade' not in columns:
        print("➕ Adding security_grade column...")
        cursor.execute('ALTER TABLE scans ADD COLUMN security_grade TEXT')
        print("✅ security_grade column added!")
    else:
        print("✅ security_grade column already exists!")
    
    # Commit changes
    conn.commit()
    
    # Verify the fix
    cursor.execute("PRAGMA table_info(scans)")
    fixed_columns = [column[1] for column in cursor.fetchall()]
    print(f"Fixed columns: {fixed_columns}")
    
    conn.close()
    print("🎉 Database fixed successfully!")

if __name__ == '__main__':
    fix_database()