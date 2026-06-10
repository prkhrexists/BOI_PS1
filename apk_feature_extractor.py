import os
import csv
import time
import argparse
import logging

try:
    from androguard.misc import AnalyzeAPK
except ImportError as e:
    print(f"Error: androguard is not installed or has an issue. Details: {e}")
    exit(1)

def load_labels(csv_path):
    """Loads the ground truth labels from the given CSV file."""
    labels = {}
    if not os.path.exists(csv_path):
        return labels
    
    with open(csv_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if 'filename' in row and 'ground_truth_label' in row:
                labels[row['filename']] = row['ground_truth_label']
    return labels

def extract_features(apk_path):
    """Extracts required static features from an APK using Androguard."""
    start_time = time.time()
    
    features = {
        'num_permissions': 0,
        'has_BIND_ACCESSIBILITY_SERVICE': 0,
        'has_READ_SMS': 0,
        'has_RECEIVE_SMS': 0,
        'has_SYSTEM_ALERT_WINDOW': 0,
        'has_SEND_SMS': 0,
        'num_activities': 0,
        'num_services': 0,
        'num_receivers': 0,
        'num_native_libraries': 0,
        'num_total_api_calls': 0,
        'has_crypto_apis': 0,
        'has_reflection_apis': 0,
        'extraction_time_ms': 0
    }
    
    try:
        # Analyze APK
        a, d, dx = AnalyzeAPK(apk_path)
        
        # 1. Permissions
        permissions = a.get_permissions()
        features['num_permissions'] = len(permissions)
        
        perm_upper = [p.upper() for p in permissions]
        
        if any("BIND_ACCESSIBILITY_SERVICE" in p for p in perm_upper):
            features['has_BIND_ACCESSIBILITY_SERVICE'] = 1
        if any("READ_SMS" in p for p in perm_upper):
            features['has_READ_SMS'] = 1
        if any("RECEIVE_SMS" in p for p in perm_upper):
            features['has_RECEIVE_SMS'] = 1
        if any("SYSTEM_ALERT_WINDOW" in p for p in perm_upper):
            features['has_SYSTEM_ALERT_WINDOW'] = 1
        if any("SEND_SMS" in p for p in perm_upper):
            features['has_SEND_SMS'] = 1
            
        # 2. Components
        features['num_activities'] = len(a.get_activities())
        features['num_services'] = len(a.get_services())
        features['num_receivers'] = len(a.get_receivers())
        
        # 3. Native libraries (.so files)
        so_files = [f for f in a.get_files() if f.endswith('.so')]
        features['num_native_libraries'] = len(so_files)
        
        # 4. API Calls
        total_calls = 0
        has_crypto = 0
        has_reflection = 0
        
        # Iterate over all external classes (Android Framework APIs, 3rd party libs, etc.)
        for ext_class in dx.get_external_classes():
            class_name = ext_class.name
            
            for ext_meth in ext_class.get_methods():
                num_calls = len(ext_meth.get_xref_from())
                total_calls += num_calls
                
                # Check for Crypto and Reflection usage
                if num_calls > 0:
                    if not has_crypto and ('javax/crypto' in class_name or 'java/security' in class_name):
                        has_crypto = 1
                    if not has_reflection and 'java/lang/reflect' in class_name:
                        has_reflection = 1
                        
        features['num_total_api_calls'] = total_calls
        features['has_crypto_apis'] = has_crypto
        features['has_reflection_apis'] = has_reflection
        
    except Exception as e:
        raise Exception(f"Androguard failed to process the file (might be corrupt or unsupported format): {str(e)}")
        
    end_time = time.time()
    features['extraction_time_ms'] = int((end_time - start_time) * 1000)
    
    return features

def main(dataset_csv, input_folder, output_csv):
    # Disable noisy androguard logging
    logging.getLogger('androguard').setLevel(logging.ERROR)
    logging.getLogger('androguard.axml').setLevel(logging.ERROR)
    
    labels = load_labels(dataset_csv)
    if not labels:
        print(f"Warning: Could not load labels from {dataset_csv}. They will be set to 'unknown'.")

    if not os.path.isdir(input_folder):
        print(f"Error: Directory '{input_folder}' does not exist.")
        return

    apk_files = [f for f in os.listdir(input_folder) if f.lower().endswith('.apk')]
    
    if not apk_files:
        print(f"No APK files found in '{input_folder}'.")
        return

    print(f"Found {len(apk_files)} APK files. Starting feature extraction...")
    print(f"Results will be saved to: {output_csv}\n")

    fieldnames = [
        'filename', 'num_permissions', 'has_BIND_ACCESSIBILITY_SERVICE', 'has_READ_SMS',
        'has_RECEIVE_SMS', 'has_SYSTEM_ALERT_WINDOW', 'has_SEND_SMS',
        'num_activities', 'num_services', 'num_receivers', 'num_native_libraries',
        'num_total_api_calls', 'has_crypto_apis', 'has_reflection_apis',
        'extraction_time_ms', 'ground_truth_label'
    ]

    with open(output_csv, mode='w', newline='', encoding='utf-8') as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()

        for i, filename in enumerate(apk_files):
            file_path = os.path.join(input_folder, filename)
            label = labels.get(filename, 'unknown')
            
            print(f"[{i+1}/{len(apk_files)}] Extracting features from {filename}...")
            
            try:
                features = extract_features(file_path)
                features['filename'] = filename
                features['ground_truth_label'] = label
                
                writer.writerow(features)
                csv_file.flush() # Ensure data is saved incrementally
                print(f"  - Success! (Extraction took {features['extraction_time_ms']} ms)")
                
            except Exception as e:
                print(f"  - ERROR processing {filename}: {e}")
                print(f"  - Writing default 0s for this APK to ensure it's in the dataset.")
                features = {k: 0 for k in fieldnames}
                features['filename'] = filename
                features['ground_truth_label'] = label
                writer.writerow(features)
                csv_file.flush()
                
    print(f"\nExtraction complete. All valid features saved to {output_csv}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Extract features from APKs using Androguard and map them to ground truth labels.")
    parser.add_argument("labels_csv", help="Path to the labeled_dataset.csv file (for matching ground truth labels).")
    parser.add_argument("input_folder", help="Path to the folder containing APK files.")
    parser.add_argument("--output", default="features.csv", help="Output CSV filename (default: features.csv).")
    
    args = parser.parse_args()
    main(args.labels_csv, args.input_folder, args.output)
