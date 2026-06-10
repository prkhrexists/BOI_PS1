import os
import hashlib
import csv
import time
import requests
import argparse

# VirusTotal API v3 endpoint for file reports
VT_API_URL = "https://www.virustotal.com/api/v3/files/{hash}"

def compute_sha256(file_path):
    """Computes the SHA-256 hash of a file."""
    sha256_hash = hashlib.sha256()
    with open(file_path, "rb") as f:
        # Read and update hash string value in blocks of 4K
        for byte_block in iter(lambda: f.read(4096), b""):
            sha256_hash.update(byte_block)
    return sha256_hash.hexdigest()

def determine_label(malicious_count):
    """
    Determines the ground truth label based on malicious detections.
    Rules:
    - malicious if > 15
    - benign if < 3
    - grey otherwise
    """
    if malicious_count > 15:
        return "malicious"
    elif malicious_count < 3:
        return "benign"
    else:
        return "grey"

def main(input_folder, output_csv):
    api_key = os.environ.get("VT_API_KEY")
    if not api_key:
        print("Error: VT_API_KEY environment variable not set.")
        print("Please set it using: set VT_API_KEY=your_api_key (Windows) or export VT_API_KEY=your_api_key (Linux/Mac)")
        return

    headers = {
        "x-apikey": api_key
    }

    # Open the CSV file for writing
    with open(output_csv, mode='w', newline='', encoding='utf-8') as csv_file:
        fieldnames = ['filename', 'sha256', 'vt_detections', 'vt_total_engines', 'ground_truth_label']
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()

        if not os.path.isdir(input_folder):
            print(f"Error: Directory '{input_folder}' does not exist.")
            return

        # Find all apk files in the specified folder
        apk_files = [f for f in os.listdir(input_folder) if f.lower().endswith('.apk')]
        
        if not apk_files:
            print(f"No APK files found in '{input_folder}'.")
            return

        print(f"Found {len(apk_files)} APK files. Starting processing...")
        print(f"Output will be saved to: {output_csv}")

        for i, filename in enumerate(apk_files):
            file_path = os.path.join(input_folder, filename)
            
            print(f"\n[{i+1}/{len(apk_files)}] Processing {filename}...")
            
            # 1. Compute SHA-256
            sha256 = compute_sha256(file_path)
            print(f"  - SHA-256: {sha256}")
            
            # 2. Query VirusTotal
            url = VT_API_URL.format(hash=sha256)
            
            try:
                response = requests.get(url, headers=headers)
                
                vt_detections = 0
                vt_total_engines = 0
                ground_truth_label = "grey" # default if not found
                
                if response.status_code == 200:
                    data = response.json()
                    stats = data.get('data', {}).get('attributes', {}).get('last_analysis_stats', {})
                    
                    # Calculate total engines and detections
                    malicious = stats.get('malicious', 0)
                    undetected = stats.get('undetected', 0)
                    harmless = stats.get('harmless', 0)
                    suspicious = stats.get('suspicious', 0)
                    timeout = stats.get('timeout', 0)
                    failure = stats.get('type-unsupported', 0)
                    
                    vt_detections = malicious
                    vt_total_engines = malicious + undetected + harmless + suspicious + timeout + failure
                    
                    ground_truth_label = determine_label(vt_detections)
                    print(f"  - Detections: {vt_detections}/{vt_total_engines} -> Label: {ground_truth_label}")
                    
                elif response.status_code == 404:
                    print(f"  - Hash not found on VirusTotal (404). File needs to be uploaded first.")
                    vt_detections = 0
                    vt_total_engines = 0
                    ground_truth_label = "unknown"
                elif response.status_code == 429:
                    print(f"  - Error: Rate limit exceeded (429). Consider waiting longer between requests.")
                    ground_truth_label = "error_rate_limit"
                else:
                    print(f"  - Error: API returned status code {response.status_code}")
                    print(response.text)
                    ground_truth_label = "error"
                    
                # Write to CSV
                writer.writerow({
                    'filename': filename,
                    'sha256': sha256,
                    'vt_detections': vt_detections,
                    'vt_total_engines': vt_total_engines,
                    'ground_truth_label': ground_truth_label
                })
                # Flush to ensure data is saved incrementally in case of interruption
                csv_file.flush() 
                
            except Exception as e:
                print(f"  - Exception occurred: {e}")
                writer.writerow({
                    'filename': filename,
                    'sha256': sha256,
                    'vt_detections': -1,
                    'vt_total_engines': -1,
                    'ground_truth_label': "error"
                })

            # Rate limiting (4 requests/minute for free tier)
            # 60 seconds / 4 requests = 15 seconds per request.
            # We sleep for 15 seconds after each request to ensure we stay under the limit.
            if i < len(apk_files) - 1:
                print("  - Sleeping for 15 seconds to respect VirusTotal free tier rate limits (4 req/min)...")
                time.sleep(15)

    print(f"\nFinished processing all files. Results saved to {output_csv}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Scan a folder of APKs and query their hashes against VirusTotal.")
    parser.add_argument("input_folder", help="Path to the folder containing APK files.")
    parser.add_argument("--output", default="labeled_dataset.csv", help="Output CSV filename (default: labeled_dataset.csv).")
    
    args = parser.parse_args()
    main(args.input_folder, args.output)
