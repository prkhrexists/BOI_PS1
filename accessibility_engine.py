import os
import csv
import argparse
from loguru import logger

try:
    from androguard.misc import AnalyzeAPK
except ImportError as e:
    print(f"Error: androguard is not installed or has an issue. Details: {e}")
    exit(1)

def load_features(csv_path):
    """Loads the previously extracted features from features.csv"""
    features = {}
    if not os.path.exists(csv_path):
        return features
    with open(csv_path, 'r', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            if 'filename' in row:
                features[row['filename']] = row
    return features

def check_dangerous_apis(dx):
    """
    Checks for the presence of specific Accessibility Abuse APIs.
    Returns 1 if any are found, 0 otherwise.
    """
    keywords = ['performGlobalAction', 'findAccessibilityNodeInfosByText', 'getSource', 'setAction', 'TYPE_VIEW_CLICKED']
    
    # 1. Check method calls (APIs used by the app)
    for ext_class in dx.get_external_classes():
        for ext_meth in ext_class.get_methods():
            if len(ext_meth.get_xref_from()) > 0:
                if any(k in ext_meth.name for k in keywords):
                    return 1
                    
    # 2. Check strings (sometimes reflective calls or constants)
    for s in dx.get_strings():
        val = s.get_value()
        if isinstance(val, str) and any(k in val for k in keywords):
            return 1
            
    # 3. Check field usages
    for c in dx.get_classes():
        for f in c.get_fields():
            if any(k in f.name for k in keywords):
                return 1
                
    return 0

def main(features_csv, input_folder, output_csv):
    # Disable noisy androguard logging
    logger.disable("androguard")
    
    existing_features = load_features(features_csv)
    if not existing_features:
        print(f"Warning: Could not load {features_csv}. Proceeding without prior features.")

    if not os.path.isdir(input_folder):
        print(f"Error: Directory '{input_folder}' does not exist.")
        return

    apk_files = [f for f in os.listdir(input_folder) if f.lower().endswith('.apk')]
    
    if not apk_files:
        print(f"No APK files found in '{input_folder}'.")
        return

    print(f"Found {len(apk_files)} APK files. Running Accessibility Detection Engine...")

    fieldnames = [
        'filename', 'Cat_A_Permission', 'Cat_B_DangerousAPI', 'Cat_C_BehaviorChain', 
        'Cat_D_OverlayCombo', 'Verdict'
    ]

    with open(output_csv, mode='w', newline='', encoding='utf-8') as csv_file:
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()

        for i, filename in enumerate(apk_files):
            file_path = os.path.join(input_folder, filename)
            
            print(f"\n[{i+1}/{len(apk_files)}] Analyzing {filename}...")
            
            # Load features from CSV if available, otherwise default to 0
            feat_row = existing_features.get(filename, {})
            has_bind_acc = int(feat_row.get('has_BIND_ACCESSIBILITY_SERVICE', 0))
            has_read_sms = int(feat_row.get('has_READ_SMS', 0))
            has_system_alert = int(feat_row.get('has_SYSTEM_ALERT_WINDOW', 0))
            
            cat_a = has_bind_acc
            cat_b = 0
            
            try:
                # We still need to decompile to check Cat_B
                a, d, dx = AnalyzeAPK(file_path)
                
                # Fallback: If features weren't in CSV, extract them dynamically here
                if filename not in existing_features:
                    permissions = [p.upper() for p in a.get_permissions()]
                    has_bind_acc = 1 if any("BIND_ACCESSIBILITY_SERVICE" in p for p in permissions) else 0
                    has_read_sms = 1 if any("READ_SMS" in p for p in permissions) else 0
                    has_system_alert = 1 if any("SYSTEM_ALERT_WINDOW" in p for p in permissions) else 0
                    cat_a = has_bind_acc

                cat_b = check_dangerous_apis(dx)
            except Exception as e:
                print(f"  - Warning: Androguard analysis failed for {filename}: {e}")
                print(f"  - Proceeding with static features only (Cat_B will be 0)")

            # Compute logic based on rules
            cat_c = 1 if (has_bind_acc == 1 and has_read_sms == 1 and cat_b == 1) else 0
            cat_d = 1 if (has_system_alert == 1 and has_bind_acc == 1) else 0

            if cat_c == 1 or cat_d == 1:
                verdict = "CONFIRMED"
            elif cat_a == 1 and cat_b == 1:
                verdict = "SUSPECTED"
            else:
                verdict = "CLEAN"
                
            print(f"  - Cat_A: {cat_a} | Cat_B: {cat_b} | Cat_C: {cat_c} | Cat_D: {cat_d}")
            print(f"  - Verdict: {verdict}")

            writer.writerow({
                'filename': filename,
                'Cat_A_Permission': cat_a,
                'Cat_B_DangerousAPI': cat_b,
                'Cat_C_BehaviorChain': cat_c,
                'Cat_D_OverlayCombo': cat_d,
                'Verdict': verdict
            })
            csv_file.flush()

    print(f"\nEngine execution complete. Results saved to {output_csv}")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Accessibility Abuse Detection Engine")
    parser.add_argument("features_csv", help="Path to features.csv from previous step")
    parser.add_argument("input_folder", help="Path to the folder containing raw APK files")
    parser.add_argument("--output", default="accessibility_results.csv", help="Output CSV filename (default: accessibility_results.csv)")
    
    args = parser.parse_args()
    main(args.features_csv, args.input_folder, args.output)
