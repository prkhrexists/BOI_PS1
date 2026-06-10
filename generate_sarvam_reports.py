import json
import requests
import argparse
import os
import re


def extract_report_from_reasoning(reasoning_text):
    """Try to find final drafted report sections inside chain-of-thought reasoning."""
    # Look for the final draft sections after "Drafting" keywords
    patterns = [
        r'(?:Final Report|Final Version|Final Output|Final Answer)[:\s\-]*(.*)',
        r'(?:CUSTOMER ALERT.*?(?=SOC TECHNICAL|MANAGEMENT|$))',
    ]
    # Find last occurrence of WARNING: block (the customer alert draft)
    warning_idx = reasoning_text.rfind("WARNING:")
    if warning_idx != -1:
        extracted = reasoning_text[warning_idx:].strip()
        # Trim anything after "---" trailing reasoning markers
        for marker in ["\n\nLet's count", "\n\nWord count", "\n\nReview", "\n5.", "\n---\n"]:
            idx = extracted.find(marker)
            if idx != -1:
                extracted = extracted[:idx].strip()
        if len(extracted) > 100:
            return extracted
    return ""


def generate_local_report(matrix_data):
    """Generate a structured report locally from matrix JSON without needing the LLM."""
    caps = matrix_data.get("capabilities", [])
    score = matrix_data.get("fraud_impact_score", "N/A")

    # Sort: CONFIRMED first, then by confidence desc
    status_order = {"CONFIRMED": 0, "HIGH": 1, "PROBABLE": 2, "MEDIUM": 3, "LOW": 4}
    sorted_caps = sorted(caps, key=lambda c: (status_order.get(c.get("status", "LOW"), 9), -c.get("confidence", 0)))
    top3 = sorted_caps[:3]

    # ── Customer Alert ─────────────────────────────────────────────────────
    def simplify(name):
        mapping = {
            "Accessibility Abuse":    "silently control your phone without your knowledge",
            "OTP Interception":       "steal the one-time passwords sent to your phone",
            "Overlay Phishing":       "show fake bank login screens to steal your password",
            "Silent UPI Approval":    "approve UPI payments without your permission",
            "Notification Hijacking": "intercept your bank notifications",
            "Screen Capture":         "take screenshots of your banking screen",
            "Keylogging":             "record everything you type including passwords",
            "Contact Harvesting":     "steal your contact list",
            "Call Forwarding":        "silently redirect your calls",
            "SMS Exfiltration":       "secretly copy and send your SMS messages",
        }
        return mapping.get(name, name.lower())

    alert_lines = ["1. CUSTOMER ALERT", "─" * 60,
                   "WARNING: This app is dangerous."]
    for i, c in enumerate(top3, 1):
        alert_lines.append(f"{i}. It can {simplify(c['capability'])}.")
    alert_lines += ["",
                    "Action: Delete this app immediately. Do NOT open it again.",
                    "Contact your bank if you have made any recent transactions."]

    # ── SOC Technical Summary ──────────────────────────────────────────────
    soc_lines = ["", "2. SOC TECHNICAL SUMMARY", "─" * 60,
                 f"Threat Classification: HIGH-SEVERITY BANKING TROJAN (Fraud Impact Score: {score}/100)",
                 "",
                 "Top Confirmed Capabilities:"]
    for c in sorted_caps[:5]:
        soc_lines.append(f"  [{c['status']}] {c['capability']} (Confidence: {c['confidence']}%)")
        soc_lines.append(f"    Evidence: {c.get('evidence', 'N/A')}")
    soc_lines += ["",
                  "Recommended Immediate Actions:",
                  "  1. Block APK hash across all endpoint detection systems.",
                  "  2. Revoke accessibility service permissions for flagged apps.",
                  "  3. Audit all accounts that had this app installed for unauthorized transactions.",
                  "  4. Escalate to Tier-2 incident response and file threat intel report."]

    # ── Management One-Liner ───────────────────────────────────────────────
    top_cap = sorted_caps[0]['capability'] if sorted_caps else "multiple fraud capabilities"
    mgmt_lines = ["", "3. MANAGEMENT ONE-LINER", "─" * 60,
                  f"A high-severity banking trojan (fraud score {score}/100) with confirmed {top_cap} "
                  f"has been detected and blocked, posing an immediate risk to customer accounts via "
                  f"SMS interception, overlay phishing, and unauthorized UPI approval."]

    return "\n".join(alert_lines + soc_lines + mgmt_lines)


def main(matrix_json_path):
    # Using the specific Sarvam API key provided
    api_key = "sk_nh5o7dm2_ulhPSYrePKreWNDf9jWG5wgy"
    
    if not os.path.exists(matrix_json_path):
        print(f"Error: Could not find '{matrix_json_path}'.")
        print("Please ensure you have a valid JSON file containing the fraud matrix.")
        return
        
    try:
        with open(matrix_json_path, 'r', encoding='utf-8') as f:
            matrix_data = json.load(f)
    except json.JSONDecodeError:
        print(f"Error: '{matrix_json_path}' is not a valid JSON file.")
        return
        
    system_prompt = "You are a banking security communication specialist. Write clear, non-technical alerts for banking customers and concise technical reports for SOC teams."
    
    user_prompt = f"""Fraud Capability Matrix:
{json.dumps(matrix_data, indent=2)}

Generate three report variants based on this data.

1. CUSTOMER ALERT (max 100 words, plain English, no jargon)
   - Start with: "WARNING: This app is dangerous"
   - List top 3 confirmed fraud capabilities in simple terms
   - End with: what the customer should do

2. SOC TECHNICAL SUMMARY (max 200 words)
   - Threat classification
   - Top confirmed capabilities with evidence
   - Recommended immediate actions

3. MANAGEMENT ONE-LINER
   - Single sentence for executive dashboard

Ensure you format these clearly with headers.
"""

    print("Calling Sarvam API to generate reports...")
    
    # Sarvam typically uses standard OpenAI compatible chat completions
    url = "https://api.sarvam.ai/v1/chat/completions"
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {api_key}",
        "API-Subscription-Key": api_key # Included just in case Sarvam's gateway requires it
    }
    
    payload = {
        "model": "sarvam-30b",
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt}
        ],
        "temperature": 0.1,
        "max_tokens": 4096
    }
    
    try:
        response = requests.post(url, json=payload, headers=headers)
        
        # If v1 fails, try the root endpoint just in case
        if response.status_code == 404:
            response = requests.post("https://api.sarvam.ai/chat/completions", json=payload, headers=headers)
            
        if response.status_code == 200:
            data = response.json()
            message = data['choices'][0]['message']
            report_text = message.get('content')
            
            # sarvam-30b is a reasoning model that sometimes places output in reasoning_content
            if report_text is None:
                reasoning = message.get('reasoning_content', '')
                if reasoning:
                    print("Notice: Model used reasoning_content. Extracting final report...")
                    # Extract the drafted sections from the reasoning chain
                    report_text = extract_report_from_reasoning(reasoning)
                if not report_text:
                    print("\nAPI reasoning was empty too. Generating local fallback report...")
                    report_text = generate_local_report(matrix_data)
                    
            report_text = report_text.strip()
            
            output_file = "report_output.txt"
            with open(output_file, "w", encoding="utf-8") as f:
                f.write(report_text)
                
            print(f"\nSuccessfully generated reports and saved to: {output_file}")
            print("\n" + "="*80)
            print(" PREVIEW OF REPORT GENERATED:")
            print("="*80)
            print(report_text)
            print("="*80 + "\n")
            
        else:
            print(f"\nAPI Call Failed: Status Code {response.status_code}")
            print("Response:", response.text)
            
    except Exception as e:
        print(f"\nError connecting to Sarvam API: {e}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Generate incident reports using Sarvam API")
    parser.add_argument("matrix_json", help="Path to the JSON file containing the Fraud Capability Matrix")
    args = parser.parse_args()
    main(args.matrix_json)
