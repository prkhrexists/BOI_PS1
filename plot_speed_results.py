import pandas as pd
import matplotlib.pyplot as plt
import numpy as np
import os
import argparse

def main(csv_path):
    # Auto-generate a dummy file if the user hasn't created one yet
    if not os.path.exists(csv_path):
        print(f"Notice: '{csv_path}' not found. Generating a sample dataset to demonstrate the graph...")
        sample_data = {
            'apk_name': ['malware_1.apk', 'malware_2.apk', 'benign_1.apk', 'malware_3.apk', 'benign_2.apk'],
            'static_seconds': [8.4, 9.1, 45.2, 7.8, 11.4], # Dummy times: 45.2 simulates a big file like F-Droid
            'full_pipeline_seconds': [12.1, 14.2, 51.5, 11.2, 15.6]
        }
        df = pd.DataFrame(sample_data)
        df.to_csv(csv_path, index=False)
    else:
        df = pd.read_csv(csv_path)
    
    # Compute metrics
    static_mean = df['static_seconds'].mean()
    static_min = df['static_seconds'].min()
    static_max = df['static_seconds'].max()
    
    full_mean = df['full_pipeline_seconds'].mean()
    full_min = df['full_pipeline_seconds'].min()
    full_max = df['full_pipeline_seconds'].max()
    
    print("\n--- Speed Results (Seconds) ---")
    print(f"Static Only   | Mean: {static_mean:.2f}s, Min: {static_min:.2f}s, Max: {static_max:.2f}s")
    print(f"Full Pipeline | Mean: {full_mean:.2f}s, Min: {full_min:.2f}s, Max: {full_max:.2f}s")
    
    # Baselines
    manual_expert = 21600.0  # 6 hours in seconds
    hash_triage = 2.0        # VT lookup taking 2s
    
    categories = ['Manual Expert', 'Full Pipeline', 'Static Only', 'Hash Triage']
    times = [manual_expert, full_mean, static_mean, hash_triage]
    
    # Create the chart
    plt.figure(figsize=(10, 6))
    
    # Professional color palette (Deep Red for manual, varying blues/greens for automated)
    colors = ['#d35400', '#2980b9', '#16a085', '#27ae60']
    
    bars = plt.bar(categories, times, color=colors, width=0.65, edgecolor='black', linewidth=1.2, alpha=0.9)
    
    # Y-Axis Log Scale
    plt.yscale('log')
    plt.ylabel('Time in Seconds (Log Scale)', fontsize=12, fontweight='bold')
    plt.title('Analysis Time Comparison — This System vs. Manual Expert Review', fontsize=14, fontweight='bold', pad=25)
    
    # Add speedup multipliers and exact seconds as text labels
    for bar, time_val in zip(bars, times):
        speedup = manual_expert / time_val
        y_pos = bar.get_height()
        
        # Speedup Multiplier above the bar
        if time_val == manual_expert:
            top_text = "Baseline\n(1x)"
        else:
            top_text = f"{speedup:,.0f}x Faster"
            
        plt.text(bar.get_x() + bar.get_width()/2., y_pos * 1.25, 
                 top_text, ha='center', va='bottom', fontsize=11, fontweight='bold', color='black')
                 
        # Exact seconds inside the bar
        time_text = f"{time_val:,.1f}s"
        plt.text(bar.get_x() + bar.get_width()/2., y_pos * 0.75, 
                 time_text, ha='center', va='top', fontsize=10, color='white', fontweight='bold')
                 
    # Formatting
    plt.grid(axis='y', linestyle='--', alpha=0.6, which='both')
    plt.gca().set_axisbelow(True)
    plt.xticks(fontsize=11, fontweight='bold')
    
    # Adjust layout to fit text and save
    plt.tight_layout()
    plt.savefig('speed_comparison.png', dpi=300)
    print("\nSaved high-resolution plot to: speed_comparison.png")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Plot speed comparisons against manual baseline.")
    parser.add_argument("--csv", default="speed_results.csv", help="Path to your speed_results.csv file")
    args = parser.parse_args()
    main(args.csv)
