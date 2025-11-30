import os
from dotenv import load_dotenv

# Test 1: Check environment variables
load_dotenv()
api_key = os.getenv('VIRUSTOTAL_API_KEY')
print(f"API Key loaded: {'✅' if api_key else '❌'} {api_key}")

# Test 2: Check imports
try:
    import flask
    import requests
    import bs4  # ← CHANGED from beautifulsoup4 to bs4
    print("✅ All imports working")
except ImportError as e:
    print(f"❌ Import error: {e}")

# Test 3: Check file contents
print("\nFile contents check:")
with open('requirements.txt', 'r') as f:
    req_content = f.read()
    print(f"requirements.txt: {len(req_content.splitlines())} lines")
    print("Content:")
    print(req_content)

with open('.env', 'r') as f:
    env_content = f.read()
    print(f".env: {len(env_content.splitlines())} lines")
    print("Content:")
    print(env_content)