import pandas as pd
import numpy as np
import xgboost as xgb
import matplotlib.pyplot as plt
import seaborn as sns
import shap
import json
import argparse
import joblib
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score, roc_auc_score, confusion_matrix, roc_curve
import warnings

# Suppress some seaborn/matplotlib warnings for cleaner output
warnings.filterwarnings('ignore')

def main(features_csv):
    print(f"Loading data from {features_csv}...")
    try:
        df = pd.read_csv(features_csv)
    except FileNotFoundError:
        print(f"Error: {features_csv} not found.")
        return

    # Filter only malicious and benign for binary classification
    df = df[df['ground_truth_label'].isin(['malicious', 'benign'])].copy()
    
    if len(df) == 0:
        print("Error: No valid 'malicious' or 'benign' labels found in the dataset.")
        print("Ensure your features.csv has valid ground truth labels before training.")
        return
        
    # Convert to binary label: malicious -> 1, benign -> 0
    df['label'] = df['ground_truth_label'].apply(lambda x: 1 if x == 'malicious' else 0)
    
    # Drop non-feature columns
    cols_to_drop = ['filename', 'ground_truth_label', 'label']
    X = df.drop(columns=[col for col in cols_to_drop if col in df.columns])
    y = df['label']
    
    # Check if we have enough samples to split
    if len(df) < 5:
        print("Warning: Dataset is too small for a meaningful train-test split.")
        
    # 2. Train-Test Split (80/20 Stratified)
    try:
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, stratify=y, random_state=42)
    except ValueError as e:
        print(f"Could not stratify (perhaps only 1 class is present in the tiny sample dataset?): {e}")
        # Fallback without stratify for testing tiny dummy datasets
        X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    # 3. Train XGBoost Model
    print("Training XGBoost classifier...")
    model = xgb.XGBClassifier(n_estimators=100, max_depth=6, random_state=42, eval_metric='logloss')
    model.fit(X_train, y_train)
    
    # 4. Predictions & Metrics
    print("Evaluating model...")
    y_pred = model.predict(X_test)
    y_prob = model.predict_proba(X_test)[:, 1]
    
    acc = accuracy_score(y_test, y_pred)
    prec = precision_score(y_test, y_pred, zero_division=0)
    rec = recall_score(y_test, y_pred, zero_division=0)
    f1 = f1_score(y_test, y_pred, zero_division=0)
    
    try:
        auc = roc_auc_score(y_test, y_prob)
    except ValueError:
        auc = 0.0 # handles case where test set has only 1 class
        
    cm = confusion_matrix(y_test, y_pred)
    if cm.shape == (2,2):
        tn, fp, fn, tp = cm.ravel()
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    else:
        tn, fp, fn, tp = 0, 0, 0, 0
        fpr = 0.0
        
    print(f"\n--- Model Metrics ---")
    print(f"Accuracy:  {acc:.4f}")
    print(f"Precision: {prec:.4f}")
    print(f"Recall:    {rec:.4f}")
    print(f"F1-Score:  {f1:.4f}")
    print(f"AUC-ROC:   {auc:.4f}")
    print(f"FPR:       {fpr:.4f}")
    
    # Save Metrics to JSON
    metrics = {
        'accuracy': float(acc),
        'precision': float(prec),
        'recall': float(rec),
        'f1_score': float(f1),
        'auc_roc': float(auc),
        'false_positive_rate': float(fpr)
    }
    with open('metrics_summary.json', 'w') as f:
        json.dump(metrics, f, indent=4)
        
    # 5. Save Confusion Matrix
    print("Generating visualizations...")
    plt.figure(figsize=(7, 5))
    if cm.shape == (2,2):
        group_names = ['True Negative (TN)', 'False Positive (FP)', 'False Negative (FN)', 'True Positive (TP)']
        group_counts = ["{0:0.0f}".format(value) for value in cm.ravel()]
        labels = [f"{v1}\n{v2}" for v1, v2 in zip(group_names, group_counts)]
        labels = np.asarray(labels).reshape(2,2)
        sns.heatmap(cm, annot=labels, fmt='', cmap='Blues', cbar=False, 
                    xticklabels=['Predicted Benign', 'Predicted Malicious'], 
                    yticklabels=['Actual Benign', 'Actual Malicious'])
    else:
        sns.heatmap(cm, annot=True, fmt='d', cmap='Blues')
        
    plt.xlabel('Predicted Label')
    plt.ylabel('Actual Label')
    plt.title('Confusion Matrix')
    plt.savefig('confusion_matrix.png', bbox_inches='tight', dpi=300)
    plt.close()
    
    # 6. Save ROC Curve
    try:
        fpr_curve, tpr_curve, _ = roc_curve(y_test, y_prob)
        plt.figure(figsize=(7, 5))
        plt.plot(fpr_curve, tpr_curve, color='darkorange', lw=2, label=f'ROC curve (AUC = {auc:.3f})')
        plt.plot([0, 1], [0, 1], color='navy', lw=2, linestyle='--')
        plt.xlim([0.0, 1.0])
        plt.ylim([0.0, 1.05])
        plt.xlabel('False Positive Rate')
        plt.ylabel('True Positive Rate')
        plt.title('Receiver Operating Characteristic (ROC)')
        plt.legend(loc="lower right")
        plt.savefig('roc_curve.png', bbox_inches='tight', dpi=300)
        plt.close()
    except Exception as e:
        print(f"Skipping ROC plot generation (not enough data classes): {e}")
    
    # 7. SHAP Beeswarm Plot (Feature Importance)
    try:
        explainer = shap.TreeExplainer(model)
        shap_values = explainer(X_test)
        
        plt.figure(figsize=(10, 6))
        shap.summary_plot(shap_values, X_test, show=False)
        plt.title("SHAP Feature Importance (Beeswarm Plot)")
        plt.tight_layout()
        plt.savefig('feature_importance_shap.png', bbox_inches='tight', dpi=300)
        plt.close()
    except Exception as e:
        print(f"Skipping SHAP plot generation: {e}")
    
    # 8. Save Model
    joblib.dump(model, 'xgboost_model.pkl')
    print("\n--- Output Files Generated ---")
    print("1. xgboost_model.pkl (Trained Model)")
    print("2. metrics_summary.json (Performance Metrics)")
    print("3. confusion_matrix.png (Heatmap)")
    print("4. roc_curve.png (ROC Plot)")
    print("5. feature_importance_shap.png (SHAP Beeswarm)")

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Train XGBoost classifier on extracted APK features")
    parser.add_argument("--features", default="features.csv", help="Path to features.csv (default: features.csv)")
    args = parser.parse_args()
    main(args.features)
