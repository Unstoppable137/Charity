import os
import json
import urllib.request
import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score
# pyrefly: ignore [missing-import]
import joblib

# Import custom feature extractor
from feature_extractor import extract_features, FEATURE_NAMES

DATASET_URL = "https://raw.githubusercontent.com/cyberholics/Malicious-URL-detector/master/phishing_site_urls.csv"
DATASET_PATH = "phishing_site_urls.csv"
MODEL_PATH = "phishing_detector.pkl"
META_PATH = "model_meta.json"

def download_dataset():
    """Download the dataset if it doesn't exist locally."""
    if not os.path.exists(DATASET_PATH):
        print(f"Downloading dataset from {DATASET_URL}...")
        print("This might take a moment (approx. 26MB)...")
        urllib.request.urlretrieve(DATASET_URL, DATASET_PATH)
        print("Download completed successfully!")
    else:
        print("Dataset already exists locally.")

def train():
    download_dataset()
    
    print("Loading dataset...")
    df = pd.read_csv(DATASET_PATH)
    print(f"Total dataset shape: {df.shape}")
    
    # Check labels
    print("Label distribution:")
    print(df['Label'].value_counts())
    
    # Balance the dataset (take 15,000 of each to make training fast and balanced)
    df_good = df[df['Label'] == 'good']
    df_bad = df[df['Label'] == 'bad']
    
    n_samples = min(len(df_good), len(df_bad), 15000)
    print(f"Sampling {n_samples} from each class (total {n_samples * 2} samples)...")
    
    df_good_sampled = df_good.sample(n=n_samples, random_state=42)
    df_bad_sampled = df_bad.sample(n=n_samples, random_state=42)
    
    df_balanced = pd.concat([df_good_sampled, df_bad_sampled]).sample(frac=1, random_state=42).reset_index(drop=True)
    
    print("Extracting features (this may take a few seconds)...")
    X = []
    y = []
    
    total = len(df_balanced)
    for idx, row in df_balanced.iterrows():
        url = row['URL']
        label = 1 if row['Label'] == 'bad' else 0 # 1 = Phishing, 0 = Safe
        
        # Show progress
        if (idx + 1) % 5000 == 0 or idx == 0 or idx == total - 1:
            print(f"Progress: {idx + 1}/{total} URLs processed...")
            
        features = extract_features(url)
        X.append(features)
        y.append(label)
        
    X = np.array(X)
    y = np.array(y)
    
    print("Splitting dataset into train/test...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Training Random Forest Classifier...")
    # max_depth=15 limits the size of the model tree in the pickle file to keep it fast and lightweight
    clf = RandomForestClassifier(n_estimators=100, max_depth=15, random_state=42, n_jobs=-1)
    clf.fit(X_train, y_train)
    
    print("Evaluating model...")
    y_pred = clf.predict(X_test)
    
    accuracy = accuracy_score(y_test, y_pred)
    precision = precision_score(y_test, y_pred)
    recall = recall_score(y_test, y_pred)
    f1 = f1_score(y_test, y_pred)
    
    print(f"Accuracy: {accuracy:.4f}")
    print(f"Precision: {precision:.4f}")
    print(f"Recall: {recall:.4f}")
    print(f"F1-Score: {f1:.4f}")
    
    # Feature Importances
    importances = clf.feature_importances_
    feature_imp_dict = {FEATURE_NAMES[i]: float(importances[i]) for i in range(len(FEATURE_NAMES))}
    # Sort feature importances
    sorted_importances = sorted(feature_imp_dict.items(), key=lambda item: item[1], reverse=True)
    
    print("\nFeature Importances:")
    for name, imp in sorted_importances:
        print(f" - {name}: {imp:.4f}")
        
    print(f"Saving model to {MODEL_PATH}...")
    joblib.dump(clf, MODEL_PATH)
    
    # Save metadata
    meta = {
        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1_score": float(f1),
        "total_samples": int(total),
        "feature_importances": dict(sorted_importances)
    }
    
    with open(META_PATH, 'w') as f:
        json.dump(meta, f, indent=4)
    print(f"Metadata saved to {META_PATH}")
    print("Training process finished successfully!")

if __name__ == "__main__":
    train()
