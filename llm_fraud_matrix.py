import os
import json
import csv
import argparse
import requests

def get_row_by_filename(csv_path, filename):
    """Fetches the specific row from a CSV where the filename matches."""
    if not os.path.exists(csv_path):
        return None
    with open(csv_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if row.get('filename') == filename:
                return row
    return None

def main(apk_filename, features_csv, accessibility_csv):
    # Use Sarvam API key
    api_key = "sk_nh5o7dm2_ulhPSYrePKreWNDf9jWG5wgy"
        
    # Gather Context
    features = get_row_by_filename(features_csv, apk_filename)
    if not features:
        print(f"Error: Could not find '{apk_filename}' in {features_csv}.")
        print("Make sure you run the feature extractor first!")
        return
        
    accessibility = get_row_by_filename(accessibility_csv, apk_filename)
    if not accessibility:
        print(f"Warning: Could not find '{apk_filename}' in {accessibility_csv}. Sending empty accessibility data.")
        accessibility = {}
        
    system_prompt = "You are a banking fraud analyst. Output ONLY valid JSON. Absolutely no reasoning, no chain of thought, no preamble. Just raw JSON."
    
    user_prompt = f"""APK Features: {json.dumps(features)}
Accessibility Results: {json.dumps(accessibility)}

Generate fraud capability assessment for these 10 categories:
OTP Interception, Silent UPI Approval, Overlay Phishing, Accessibility Abuse,
Notification Hijacking, Screen Capture, Keylogging, Contact Harvesting, 
Call Forwarding, SMS Exfiltration

For each return:
{{
  "capability": "name",
  "confidence": 0-100,
  "status": "one of [CONFIRMED, HIGH, PROBABLE, MEDIUM, LOW]",
  "evidence": "specific features that triggered this"
}}

Also return an overall "fraud_impact_score" from 0-100.
Structure your JSON with a root object containing "fraud_impact_score" and a list "capabilities" containing the 10 objects.
Ensure the output is STRICTLY valid JSON, nothing else.
"""

    print(f"Calling Sarvam API to analyze {apk_filename}...")
    
    url = "https://api.sarvam.ai/v1/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "API-Subscription-Key": api_key
    }
    
    payload = {
        "model": "sarvam-30b", 
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "temperature": 0.0,
        "max_tokens": 4096
    }
    
    try:
        response = requests.post(url, json=payload, headers=headers)
        
        # Fallback to root endpoint if v1 404s
        if response.status_code == 404:
            response = requests.post("https://api.sarvam.ai/chat/completions", json=payload, headers=headers)
            
        if response.status_code != 200:
            print(f"API Call Failed: {response.status_code}")
            print(response.text)
            return
            
        data_resp = response.json()
        message = data_resp['choices'][0]['message']
        response_text = message.get('content')
        
        # Sarvam-30b sometimes dumps the JSON into reasoning_content and leaves content as None
        if response_text is None:
            reasoning = message.get('reasoning_content')
            if reasoning and "{" in reasoning:
                print("Notice: Model put output in reasoning_content instead of content. Parsing...")
                response_text = reasoning
            else:
                print(f"\nAPI returned no content. The model might have refused the prompt.")
                print(f"Raw API Message Data:\n{json.dumps(message, indent=2)}")
                return
                
        response_text = response_text.strip()
        
        # Clean up markdown formatting if the model accidentally includes it
        if "```json" in response_text:
            response_text = response_text.split("```json")[1].split("```")[0].strip()
        elif "```" in response_text:
            response_text = response_text.split("```")[1].split("```")[0].strip()
        elif "{" in response_text:
            # Strip everything before the first { and after the last }
            start = response_text.find("{")
            end = response_text.rfind("}") + 1
            response_text = response_text[start:end]
            
        # Parse JSON
        data = json.loads(response_text)
        
        # Save for downstream scripts
        with open("matrix.json", "w", encoding="utf-8") as f:
            json.dump(data, f, indent=2)
            
        # Print Formatted Table
        print("\n" + "="*110)
        print(f" FRAUD CAPABILITY MATRIX: {apk_filename}")
        print("="*110)
        
        score = data.get('fraud_impact_score', 'Unknown')
        print(f" OVERALL FRAUD IMPACT SCORE: {score} / 100\n")
        
        print(f" {'CAPABILITY':<24} | {'STATUS':<10} | {'CONF':<4} | {'EVIDENCE'}")
        print("-" * 110)
        
        capabilities = data.get('capabilities', [])
        
        for cat in capabilities:
            name = cat.get('capability', 'Unknown')
            status = cat.get('status', 'N/A')
            conf = str(cat.get('confidence', 0))
            evidence = cat.get('evidence', '')
            
            # Wrap long evidence text to fit beautifully in the terminal
            if len(evidence) > 60:
                evidence = evidence[:57] + "..."
                
            print(f" {name:<24} | {status:<10} | {conf:<4} | {evidence}")
            
        print("="*110 + "\n")
        print("Matrix saved to matrix.json for report generation.")
        
    except json.JSONDecodeError:
        print(f"\nFailed to parse JSON. Raw output from LLM was:")
        print(response_text)
    except Exception as e:
        print(f"\nUnexpected error: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LLM Fraud Capability Matrix Generator via Sarvam API")
    parser.add_argument("apk_filename", help="Exact name of the APK in your CSVs (e.g., banker_malware.apk)")
    parser.add_argument("--features", default="features.csv", help="Path to features.csv")
    parser.add_argument("--accessibility", default="accessibility_results.csv", help="Path to accessibility_results.csv")
    args = parser.parse_args()
    main(args.apk_filename, args.features, args.accessibility)
