import os
import requests
import zipfile
import io
import argparse

API_URL = "https://mb-api.abuse.ch/api/v1/"

def download_apks(limit, output_dir):
    api_key = os.environ.get("BAZAAR_API_KEY")
    if not api_key:
        print("Error: BAZAAR_API_KEY environment variable not set.")
        print("Please get a free API key from https://bazaar.abuse.ch/ and set it:")
        print("    $env:BAZAAR_API_KEY=\"your_api_key_here\"")
        return

    if not os.path.exists(output_dir):
        os.makedirs(output_dir)
        
    print(f"Querying MalwareBazaar for Android Banking Malware...")
    
    # Query for the tag 'banker' (we ask for extra since we will filter out non-Android files)
    data = {
        'query': 'get_taginfo',
        'tag': 'banker',
        'limit': limit * 5 
    }
    
    headers = { 'API-KEY': api_key }
    
    response = requests.post(API_URL, data=data, headers=headers)
    if response.status_code != 200:
        print(f"Failed to query API. Status code: {response.status_code}")
        return
        
    json_data = response.json()
    if json_data.get('query_status') != 'ok':
        print(f"API Error: {json_data.get('query_status')}")
        return
        
    # Filter only for Android APK files
    all_samples = json_data.get('data', [])
    samples = [s for s in all_samples if s.get('file_type_mime') == 'application/vnd.android.package-archive' or s.get('file_type') == 'apk' or 'apk' in [t.lower() for t in s.get('tags', [])]]
    
    # Cap to the requested limit
    samples = samples[:limit]
    print(f"Found {len(samples)} samples. Starting download...\n")
    
    for i, sample in enumerate(samples):
        sha256 = sample.get('sha256_hash')
        file_name = sample.get('file_name', f"{sha256}.apk")
        print(f"[{i+1}/{len(samples)}] Downloading {sha256}...")
        
        # Download the specific sample
        dl_data = {
            'query': 'get_file',
            'sha256_hash': sha256
        }
        dl_resp = requests.post(API_URL, data=dl_data, headers=headers)
        
        if dl_resp.status_code == 200 and b"file_not_found" not in dl_resp.content:
            try:
                # MalwareBazaar serves files as ZIP archives protected with the password 'infected'
                with zipfile.ZipFile(io.BytesIO(dl_resp.content)) as zf:
                    # Extract the contents
                    zf.extractall(path=output_dir, pwd=b'infected')
                    
                    # Find the extracted file (usually named exactly as its SHA256)
                    extracted_files = zf.namelist()
                    if extracted_files:
                        original_name = extracted_files[0]
                        original_path = os.path.join(output_dir, original_name)
                        
                        # Rename it to have an .apk extension so your other scripts recognize it
                        final_path = os.path.join(output_dir, f"{sha256}.apk")
                        if original_path != final_path:
                            if os.path.exists(final_path):
                                os.remove(final_path)
                            os.rename(original_path, final_path)
                            
                print(f"  -> Extracted successfully to {final_path}")
            except zipfile.BadZipFile:
                print("  -> Error: Downloaded file is not a valid ZIP. Possibly rate limited.")
            except RuntimeError as e:
                if 'Bad password' in str(e):
                    print("  -> Error: Extraction failed due to password issue.")
                else:
                    print(f"  -> Error: {e}")
        else:
            print("  -> Download failed (File not found or Rate limited).")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Download malware APKs from MalwareBazaar")
    parser.add_argument("--limit", type=int, default=10, help="Number of APKs to download (default: 10)")
    parser.add_argument("--output", default="bazaar_apks", help="Folder to save the APKs (default: bazaar_apks)")
    
    args = parser.parse_args()
    download_apks(args.limit, args.output)
