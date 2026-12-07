"""
PhishDetect - train.py
CS 455 - Spring 2026

Run this script once to train the classifier. This file does not need to be rerun
unless you want to retrain the model with new data or tweak feature extraction.
"""

import os
import sys
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier

sys.path.insert(0, os.path.dirname(__file__))
from main import extract_features

DATA_PATH = os.path.join(os.path.dirname(__file__), "..", "data", "emails.csv")
MODEL_PATH = os.path.join(os.path.dirname(__file__), "..", "models", "phishdetect.pkl")

FEATURE_NAMES = [
    "urgency_keywords",
    "credential_keywords",
    "url_count",
    "suspicious_tld",
    "domain_mismatch",
    "ip_address_url",
    "exclamation_count",
    "threat_keywords",
]


def main():
    print("Loading dataset...")
    df = pd.read_csv(DATA_PATH, encoding="latin-1")

    if "text" not in df.columns or "label" not in df.columns:
        raise ValueError("emails.csv must have 'text' and 'label' columns.")

    df = df.dropna(subset=["text", "label"])
    print(f"  {len(df)} emails loaded ({df['label'].sum()} phishing, {(df['label'] == 0).sum()} legitimate)")

    print("Extracting features...")
    X = df["text"].apply(extract_features).tolist()
    y = df["label"].tolist()
    print("  Features extracted for all emails.")

    total = len(df)
    phishing = int(df["label"].sum())
    legit = int((df["label"] == 0).sum())
    pct_phish = phishing / total * 100
    pct_legit = legit / total * 100

    print("\n-- Dataset Summary ------------------------------------------------")
    print(f"  Total emails     : {total}")
    print(f"  Phishing (1)     : {phishing} ({pct_phish:.1f}%)")
    print(f"  Legitimate (0)   : {legit} ({pct_legit:.1f}%)")

    X_arr = np.array(X)
    print("\n-- Feature Coverage (% of emails that trigger each feature) -------")
    for i, name in enumerate(FEATURE_NAMES):
        col = X_arr[:, i]
        triggered = int(np.sum(col > 0))
        pct = triggered / total * 100
        bar = "█" * int(pct / 2.5)
        print(f"  {name:<25} {bar:<40} {triggered:>3}/{total} ({pct:.1f}%)")

    print(f"\nTraining Random Forest classifier on all {total} emails...")
    model = RandomForestClassifier(n_estimators=300, max_depth=10, random_state=42)
    model.fit(X, y)
    print("  Training complete.")

    importances = model.feature_importances_
    print("\n-- Feature Importance ------------------------------------------------")
    for name, score in sorted(zip(FEATURE_NAMES, importances), key=lambda x: x[1], reverse=True):
        bar = "█" * int(score * 40)
        print(f"  {name:<25} {bar:<40} {score:.3f}")

    os.makedirs(os.path.dirname(MODEL_PATH), exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"\nModel saved to: {MODEL_PATH}")
    print("Run python src/calibration.py to generate the calibrated model.")
    print("Run python src/evaluate.py for metrics and evaluation results.")
    print("Run python src/main.py to classify emails.")


if __name__ == "__main__":
    main()
