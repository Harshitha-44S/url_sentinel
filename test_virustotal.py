import os
from dotenv import load_dotenv
import requests
import time

load_dotenv()

api_key = os.getenv('VIRUSTOTAL_API_KEY')
print(f"Testing VirusTotal API Key: {api_key}")

if api_key:
    headers = {'x-apikey': api_key}
    test_url = "https://www.google.com"
    
    try:
        print("Submitting URL to VirusTotal...")
        
        # Submit URL for analysis
        response = requests.post(
            "https://www.virustotal.com/api/v3/urls",
            headers=headers,
            data={'url': test_url},
            timeout=30
        )
        
        if response.status_code == 200:
            analysis_id = response.json()['data']['id']
            print(f"✅ URL submitted successfully!")
            print(f"Analysis ID: {analysis_id}")
            
            # Wait and get report
            print("Waiting for analysis...")
            time.sleep(10)
            
            report_url = f"https://www.virustotal.com/api/v3/analyses/{analysis_id}"
            report_response = requests.get(report_url, headers=headers, timeout=30)
            
            if report_response.status_code == 200:
                report_data = report_response.json()
                stats = report_data['data']['attributes']['stats']
                print(f"✅ Analysis complete!")
                print(f"Malicious: {stats.get('malicious', 0)}")
                print(f"Suspicious: {stats.get('suspicious', 0)}")
                print(f"Harmless: {stats.get('harmless', 0)}")
                print(f"Undetected: {stats.get('undetected', 0)}")
            else:
                print(f"❌ Failed to get report: {report_response.status_code}")
                
        elif response.status_code == 429:
            print("❌ API rate limit exceeded. Please wait a minute.")
        else:
            print(f"❌ API Error: {response.status_code} - {response.text}")
            
    except Exception as e:
        print(f"❌ Error: {e}")
else:
    print("❌ No API key found")