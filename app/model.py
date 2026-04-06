import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.preprocessing import LabelEncoder
from sklearn.model_selection import train_test_split
from sklearn.metrics import classification_report, accuracy_score
import joblib
import os
import glob

def load_cicids_data():
    print("[*] Loading CICIDS2017 dataset...")
    
    # Load all CSV files in data folder
    csv_files = glob.glob('data/*.csv')
    if not csv_files:
        raise FileNotFoundError("No CSV files found in data/ folder!")
    
    print(f"[*] Found {len(csv_files)} CSV files")
    dfs = []
    for f in csv_files:
        print(f"    Loading {os.path.basename(f)}...")
        try:
            df = pd.read_csv(f, encoding='utf-8', low_memory=False)
            dfs.append(df)
        except Exception as e:
            print(f"    [WARN] Skipping {f}: {e}")
    
    df = pd.concat(dfs, ignore_index=True)
    print(f"[+] Total rows loaded: {len(df):,}")
    return df

def clean_data(df):
    print("[*] Cleaning data...")
    
    # Strip whitespace from column names
    df.columns = df.columns.str.strip()
    
    # The label column in CICIDS2017
    label_col = 'Label'
    if label_col not in df.columns:
        # Try finding it
        label_col = [c for c in df.columns if 'label' in c.lower()][0]
    
    print(f"[*] Label column: {label_col}")
    print(f"[*] Attack types found:\n{df[label_col].value_counts()}")
    
# Fix fragmentation warning
    df = df.copy()

    # Binary classification: BENIGN=0, everything else=1
    df['label'] = df[label_col].apply(
        lambda x: 0 if str(x).strip().upper() == 'BENIGN' else 1
    )

    # Drop original label column
    df = df.drop(columns=[label_col])
    
    # Drop non-numeric columns
    df = df.select_dtypes(include=[np.number, 'int64', 'float64'])
    df['label'] = df['label'] if 'label' in df.columns else df['label']
    
    # Remove infinite values and NaN
    df = df.replace([np.inf, -np.inf], np.nan)
    df = df.dropna()
    
    print(f"[+] Clean rows: {len(df):,}")
    print(f"[+] Features: {len(df.columns) - 1}")
    print(f"[+] Attack ratio: {df['label'].mean():.2%}")
    
    return df

def train_model():
    df = load_cicids_data()
    df = clean_data(df)
    
    X = df.drop('label', axis=1)
    y = df['label']
    
    # Save feature names for prediction
    feature_names = list(X.columns)
    joblib.dump(feature_names, 'data/feature_names.pkl')
    
    # Use a sample if dataset is huge (speeds up training)
    if len(df) > 200000:
        print(f"[*] Sampling 200,000 rows for faster training...")
        df_sample = df.sample(n=200000, random_state=42)
        X = df_sample.drop('label', axis=1)
        y = df_sample['label']
    
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )
    
    print(f"[*] Training set: {len(X_train):,} rows")
    print(f"[*] Test set: {len(X_test):,} rows")
    print("[*] Training Random Forest — this may take a few minutes...")
    
    model = RandomForestClassifier(
        n_estimators=100,
        max_depth=20,
        random_state=42,
        n_jobs=-1,
        class_weight='balanced'
    )
    model.fit(X_train, y_train)
    
    # Evaluate
    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\n[+] Accuracy: {acc:.4f} ({acc*100:.2f}%)")
    print("\n" + classification_report(
        y_test, y_pred,
        target_names=['Benign', 'Attack']
    ))
    
    # Save model
    os.makedirs('data', exist_ok=True)
    joblib.dump(model, 'data/model.pkl')
    print("[+] Model saved to data/model.pkl")
    
    # Show top 10 important features
    importances = pd.Series(
        model.feature_importances_, index=X.columns
    ).sort_values(ascending=False)
    print("\n[+] Top 10 most important features:")
    print(importances.head(10))
    
    return model

def load_model():
    if os.path.exists('data/model.pkl'):
        return joblib.load('data/model.pkl')
    return train_model()

def predict(features: dict) -> dict:
    model = load_model()
    feature_names = joblib.load('data/feature_names.pkl')
    
    # Build feature vector — fill missing with 0
    row = {f: features.get(f, 0) for f in feature_names}
    df = pd.DataFrame([row])
    
    # Clean inf/nan
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0)
    
    prediction = model.predict(df)[0]
    probability = model.predict_proba(df)[0]
    
    return {
        'is_attack': bool(prediction),
        'confidence': round(float(max(probability)) * 100, 2),
        'label': 'ATTACK' if prediction else 'NORMAL'
    }

if __name__ == '__main__':
    train_model()