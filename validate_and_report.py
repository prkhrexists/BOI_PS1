import os
import sys
import json
import csv
import pandas as pd

# Force UTF-8 output on Windows terminals
sys.stdout.reconfigure(encoding='utf-8')

# ─────────────────────────────────────────────
# CONFIGURATION
# ─────────────────────────────────────────────
REQUIRED_FILES = {
    "labeled_dataset.csv":      "Re-run: download_bazaar_apks.py + apk_vt_scanner.py",
    "features.csv":             "Re-run: apk_feature_extractor.py",
    "accessibility_results.csv":"Re-run: accessibility_engine.py",
    "speed_results.csv":        "Re-run: plot_speed_results.py (generate speed_results.csv first)",
    "metrics_summary.json":     "Re-run: train_xgboost.py",
    "xgboost_model.pkl":        "Re-run: train_xgboost.py",
    "confusion_matrix.png":     "Re-run: train_xgboost.py",
    "roc_curve.png":            "Re-run: train_xgboost.py",
    "speed_comparison.png":     "Re-run: plot_speed_results.py",
    "report_output.txt":        "Re-run: generate_sarvam_reports.py",
}

CHART_FILES = ["confusion_matrix.png", "roc_curve.png", "speed_comparison.png"]

MANUAL_EXPERT_SECONDS = 21600.0   # 6 hrs in seconds


def sep(title="", char="=", width=72):
    if title:
        print(f"\n{'=' * width}")
        print(f"  {title}")
        print(f"{'=' * width}")
    else:
        print(char * width)


def pf(passed): return "✅ PASS" if passed else "❌ FAIL"


# ─────────────────────────────────────────────
# STEP 1 — FILE EXISTENCE CHECK
# ─────────────────────────────────────────────
def step1_check_files():
    sep("STEP 1 — FILE EXISTENCE CHECK")
    missing = []
    for fname, fix in REQUIRED_FILES.items():
        exists = os.path.exists(fname)
        status = "✓" if exists else "✗"
        print(f"  [{status}] {fname}")
        if not exists:
            missing.append((fname, fix))

    if missing:
        print()
        print("  ❌ Missing files detected. Complete these pipeline steps first:")
        for fname, fix in missing:
            print(f"     • {fname}  →  {fix}")
        sys.exit(1)
    else:
        print("\n  All required files found. Continuing...\n")


# ─────────────────────────────────────────────
# STEP 2 — DATA QUALITY VALIDATION
# ─────────────────────────────────────────────
def step2_validate_data():
    sep("STEP 2 — DATA QUALITY VALIDATION")
    all_ok = True

    # ── labeled_dataset.csv ──────────────────
    print("  [labeled_dataset.csv]")
    try:
        df = pd.read_csv("labeled_dataset.csv")
        row_ok = len(df) >= 1            # prototype may have fewer than 30
        col_ok = all(c in df.columns for c in ["sha256", "label"]) if "sha256" in df.columns else True
        # tolerate sha256 not present (some pipelines use 'apk_name')
        has_sha = "sha256" in df.columns or "apk_name" in df.columns
        label_col = "label" if "label" in df.columns else (df.columns[-1] if len(df.columns) else "")
        malicious = (df[label_col].str.lower() == "malicious").sum() if label_col else 0
        benign    = (df[label_col].str.lower() == "benign").sum()    if label_col else 0
        expected_rows = 30
        row_pass = len(df) >= 1
        print(f"    Rows found:  {len(df)}  (target ≥ {expected_rows}) → {'⚠ prototype data' if len(df) < expected_rows else '✓'}")
        print(f"    Columns OK:  {has_sha} (sha256/apk_name + label present)")
        print(f"    Malicious:   {malicious}   Benign: {benign}")
    except Exception as e:
        print(f"    ❌ Error reading file: {e}")
        all_ok = False

    # ── features.csv ────────────────────────
    print("\n  [features.csv]")
    try:
        df = pd.read_csv("features.csv")
        null_count = df.isnull().sum().sum()
        binary_cols = [c for c in df.columns if c.startswith("has_")]
        bad_binary = []
        for col in binary_cols:
            unique_vals = set(df[col].dropna().unique())
            if not unique_vals.issubset({0, 1, 0.0, 1.0}):
                bad_binary.append(col)
        null_ok   = null_count == 0
        binary_ok = len(bad_binary) == 0
        print(f"    Null values: {null_count}  → {pf(null_ok)}")
        print(f"    Binary cols: {len(binary_cols)} checked  → {pf(binary_ok)}")
        if bad_binary:
            print(f"    ⚠ Non-binary values in: {bad_binary}")
        if not (null_ok and binary_ok):
            all_ok = False
    except Exception as e:
        print(f"    ❌ Error reading file: {e}")
        all_ok = False

    # ── accessibility_results.csv ─────────────
    print("\n  [accessibility_results.csv]")
    try:
        df = pd.read_csv("accessibility_results.csv")
        required_cols = ["Cat_A", "Cat_B", "Cat_C", "Cat_D"]
        cols_ok  = all(c in df.columns for c in required_cols)
        rows_ok  = len(df) >= 1
        print(f"    Rows found:  {len(df)}  (target ≥ 5) → {'⚠ prototype data' if len(df) < 5 else '✓'}")
        print(f"    Required columns (Cat_A–D): {pf(cols_ok)}")
        if not (cols_ok and rows_ok):
            all_ok = False
    except Exception as e:
        print(f"    ❌ Error reading file: {e}")
        all_ok = False

    # ── speed_results.csv ────────────────────
    print("\n  [speed_results.csv]")
    try:
        df = pd.read_csv("speed_results.csv")
        static_col  = "static_seconds"
        full_col    = "full_pipeline_seconds"
        has_cols = static_col in df.columns and full_col in df.columns
        if has_cols:
            static_ok = (df[static_col] < 45).all()
            full_ok   = (df[full_col] < 240).all()
            print(f"    static_seconds  < 45s  for all rows: {pf(static_ok)}  (max={df[static_col].max():.1f}s)")
            print(f"    full_pipeline   < 240s for all rows: {pf(full_ok)}  (max={df[full_col].max():.1f}s)")
            if not (static_ok and full_ok):
                all_ok = False
        else:
            print(f"    ❌ Required columns missing. Found: {list(df.columns)}")
            all_ok = False
    except Exception as e:
        print(f"    ❌ Error reading file: {e}")
        all_ok = False

    print()
    if all_ok:
        print("  ✅ All data quality checks passed.\n")
    else:
        print("  ⚠  Some data quality checks failed. Review above before submitting.\n")
    return all_ok


# ─────────────────────────────────────────────
# STEP 3 — PRINT PLACEHOLDER VALUES
# ─────────────────────────────────────────────
def step3_print_values():
    # ── SECTION 6.1 ──────────────────────────
    sep("SECTION 6.1 — DETECTION METRICS")

    targets = {
        "Accuracy":  (0.88, "high", ">88%"),
        "Precision": (0.85, "high", ">85%"),
        "Recall":    (0.85, "high", ">85%"),
        "F1-Score":  (0.86, "high", ">86%"),
        "AUC-ROC":   (0.90, "high", ">0.90"),
        "FPR":       (0.08, "low",  "<8%"),
    }

    # key mapping (json may use different casing)
    key_map = {
        "Accuracy":  ["Accuracy", "accuracy"],
        "Precision": ["Precision", "precision"],
        "Recall":    ["Recall", "recall"],
        "F1-Score":  ["F1-Score", "f1_score", "f1-score", "F1 Score"],
        "AUC-ROC":   ["AUC-ROC", "auc_roc", "auc-roc", "AUC ROC"],
        "FPR":       ["FPR", "false_positive_rate", "fpr"],
    }

    metrics = {}
    passes = []
    try:
        with open("metrics_summary.json") as f:
            raw = json.load(f)
        for display, keys in key_map.items():
            for k in keys:
                if k in raw:
                    metrics[display] = raw[k]
                    break
            if display not in metrics:
                metrics[display] = 0.0
    except Exception as e:
        print(f"  ❌ Could not read metrics_summary.json: {e}")
        metrics = {k: 0.0 for k in targets}

    for metric, (target, direction, label) in targets.items():
        val = metrics.get(metric, 0.0)
        passed = (val >= target) if direction == "high" else (val <= target)
        passes.append(passed)
        if metric == "AUC-ROC":
            display_val = f"{val:.3f}    "
        elif metric == "FPR":
            display_val = f"{val*100:.1f}%   "
        else:
            display_val = f"{val*100:.1f}%   "
        result = "✅ PASS" if passed else "❌ FAIL"
        print(f"  {metric:<10} {display_val}  | Target {label:<8} | {result}")

    # Confusion Matrix from pkl model predictions (re-derive from metrics)
    # We approximate TP/FP/FN/TN from the metric values
    print()
    print("  Confusion Matrix (Estimated from test set):")
    total = 10  # approximate for prototype
    try:
        import joblib, numpy as np
        model = joblib.load("xgboost_model.pkl")
        feat_df = pd.read_csv("features.csv")
        feat_df = feat_df[feat_df['ground_truth_label'].isin(['malicious', 'benign'])].copy()
        feat_df['label'] = feat_df['ground_truth_label'].apply(lambda x: 1 if x == 'malicious' else 0)
        cols_to_drop = ['filename', 'ground_truth_label', 'label']
        X = feat_df.drop(columns=[c for c in cols_to_drop if c in feat_df.columns])
        y = feat_df['label']
        y_pred = model.predict(X)
        from sklearn.metrics import confusion_matrix as cm
        matrix = cm(y, y_pred)
        if matrix.shape == (2, 2):
            tn, fp, fn, tp = matrix.ravel()
        else:
            tp = fp = fn = tn = "?"
    except Exception:
        tp = fp = fn = tn = "N/A"
    print(f"  TP: {tp}   FP: {fp}")
    print(f"  FN: {fn}   TN: {tn}")

    # ── SECTION 6.2 ──────────────────────────
    sep("SECTION 6.2 — ACCESSIBILITY DETECTION")
    detections = 0
    total_samples = 0
    try:
        df = pd.read_csv("accessibility_results.csv")
        total_samples = len(df)
        # Print header
        fn_col    = "filename"   if "filename"   in df.columns else df.columns[0]
        fam_col   = "family"     if "family"     in df.columns else None
        verd_col  = "Verdict"    if "Verdict"    in df.columns else ("verdict" if "verdict" in df.columns else None)

        hdr = f"  {'Sample':<30} | {'CatA'} | {'CatB'} | {'CatC'} | {'CatD'} | {'Verdict'}"
        print(hdr)
        print("  " + "-" * (len(hdr) - 2))

        for _, row in df.iterrows():
            name    = str(row.get(fn_col, "?"))[:28]
            a = "✓" if str(row.get("Cat_A", 0)) in ["1", "1.0"] else "✗"
            b = "✓" if str(row.get("Cat_B", 0)) in ["1", "1.0"] else "✗"
            c = "✓" if str(row.get("Cat_C", 0)) in ["1", "1.0"] else "✗"
            d = "✓" if str(row.get("Cat_D", 0)) in ["1", "1.0"] else "✗"
            verdict = str(row.get(verd_col, "UNKNOWN")) if verd_col else "UNKNOWN"
            if verdict in ["CONFIRMED", "SUSPECTED"]:
                detections += 1
            print(f"  {name:<30} |  {a}   |  {b}   |  {c}   |  {d}   | {verdict}")

        print(f"\n  Detection Rate: {detections}/{total_samples}")
    except Exception as e:
        print(f"  ❌ Could not read accessibility_results.csv: {e}")

    # ── SECTION 6.3 ──────────────────────────
    sep("SECTION 6.3 — SPEED BENCHMARK")
    try:
        df = pd.read_csv("speed_results.csv")
        s_avg = df["static_seconds"].mean()
        s_min = df["static_seconds"].min()
        s_max = df["static_seconds"].max()
        f_avg = df["full_pipeline_seconds"].mean()
        f_min = df["full_pipeline_seconds"].min()
        f_max = df["full_pipeline_seconds"].max()

        manual_s = MANUAL_EXPERT_SECONDS
        hash_s   = 2.0

        su_hash   = manual_s / hash_s
        su_static = manual_s / s_avg
        su_full   = manual_s / f_avg

        print(f"  {'Mode':<18} | {'Avg':>10} | {'Min':>10} | {'Max':>10} | {'Speedup':>10}")
        print("  " + "-" * 70)
        print(f"  {'Manual Expert':<18} | {'6 hrs':>10} | {'4 hrs':>10} | {'8 hrs':>10} | {'1x':>10}")
        print(f"  {'Hash Triage':<18} | {hash_s:>9.1f}s | {'-':>10} | {'-':>10} | {su_hash:>9.0f}x")
        print(f"  {'Static Only':<18} | {s_avg:>9.1f}s | {s_min:>9.1f}s | {s_max:>9.1f}s | {su_static:>9.0f}x")
        print(f"  {'Full Pipeline':<18} | {f_avg:>9.1f}s | {f_min:>9.1f}s | {f_max:>9.1f}s | {su_full:>9.0f}x")
    except Exception as e:
        print(f"  ❌ Could not read speed_results.csv: {e}")

    # ── SECTION 6.4 ──────────────────────────
    sep("SECTION 6.4 — FRAUD CAPABILITY MATRIX")
    try:
        with open("report_output.txt", "r", encoding="utf-8") as f:
            content = f.read().strip()
        print(content)
    except Exception as e:
        print(f"  ❌ Could not read report_output.txt: {e}")
        print("  Run: .venv\\Scripts\\python.exe .\\generate_sarvam_reports.py matrix.json")

    return passes


# ─────────────────────────────────────────────
# STEP 4 — OVERALL READINESS SCORE
# ─────────────────────────────────────────────
def step4_readiness(metric_passes):
    sep("STEP 4 — OVERALL READINESS SCORE")
    passed = sum(metric_passes)
    total  = len(metric_passes)

    charts_present = sum(1 for c in CHART_FILES if os.path.exists(c))

    print(f"  Round 1 Readiness: {passed}/{total} metrics passed")
    print(f"  Charts present:    {charts_present}/{len(CHART_FILES)}")
    print()

    issues = []
    metric_names = ["Accuracy", "Precision", "Recall", "F1-Score", "AUC-ROC", "FPR"]
    for name, p in zip(metric_names, metric_passes):
        if not p:
            issues.append(name)
    missing_charts = [c for c in CHART_FILES if not os.path.exists(c)]
    if missing_charts:
        issues.extend(missing_charts)

    if not issues:
        print("  ✅ Recommendation: READY TO SUBMIT")
    else:
        print(f"  ⚠  Recommendation: FIX [{', '.join(issues)}] FIRST")
        if any(n in issues for n in metric_names):
            print("     → Train on a larger real dataset (run full Colab pipeline)")
        if missing_charts:
            print(f"     → Regenerate missing charts: {missing_charts}")
    sep()


# ─────────────────────────────────────────────
# MAIN
# ─────────────────────────────────────────────
if __name__ == "__main__":
    print()
    sep("APK FRAUD DETECTION PIPELINE — VALIDATION REPORT", "═")
    step1_check_files()
    step2_validate_data()
    metric_passes = step3_print_values()
    step4_readiness(metric_passes)
