import database
import os

print("🚨 DATABASE RESET TOOL")
print("This will delete ALL scan history and create a fresh database.")
print("Use this if you're getting database schema errors.")

confirm = input("Type 'RESET' to continue, or press Enter to cancel: ")

if confirm.upper() == 'RESET':
    # Delete the database file
    if os.path.exists('scans.db'):
        os.remove('scans.db')
        print("🗑️ Old database deleted!")
    
    # Initialize fresh database
    database.init_db()
    print("✅ New database created with updated schema!")
    print("🎯 You can now run: python app.py")
else:
    print("❌ Database reset cancelled.")