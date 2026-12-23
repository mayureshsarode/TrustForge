from __future__ import annotations
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import classification_report, accuracy_score
import joblib
import os

def train_central_brain():
    current_dir = os.path.dirname(os.path.abspath(__file__))
    data_path = os.path.join(current_dir, '..', 'data', 'synthetic_rf_data.csv')
    
    if not os.path.exists(data_path):
        raise FileNotFoundError(f"Could not find dataset at {data_path}. Run generate_dataset.py first.")
        
    df = pd.read_csv(data_path)
    # Filter to ONLY unauthenticated data as requested by the user
    df = df[df['is_authenticated_sender'] == 0]
    
    # Features and Target
    # [Module 3 Integration] Use 7-feature vector when url_risk_score & qr_mismatch_score are present
    if {'url_risk_score', 'qr_mismatch_score'}.issubset(df.columns):
        X = df[['text_threat_score', 'video_fake_score', 'audio_fake_score', 'url_risk_score', 'qr_mismatch_score', 'domain_age_days', 'is_authenticated_sender']]
    else:
        X = df[['text_threat_score', 'video_fake_score', 'audio_fake_score', 'domain_age_days', 'is_authenticated_sender']]
    y = df['is_malicious']
    
    # Split
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)
    
    print("Training Random Forest Classifier...")
    # Initialize Random Forest
    rf = RandomForestClassifier(n_estimators=100, max_depth=10, random_state=42)
    
    # Train
    rf.fit(X_train, y_train)
    
    # Evaluate
    y_pred = rf.predict(X_test)
    accuracy = accuracy_score(y_test, y_pred)
    print(f"\nModel Accuracy: {accuracy:.4f}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=['Safe', 'Malicious']))
    
    # Save Model
    models_dir = os.path.join(current_dir, '..', 'models')
    os.makedirs(models_dir, exist_ok=True)
    model_path = os.path.join(models_dir, 'rf_model.joblib')
    joblib.dump(rf, model_path)
    print(f"\nModel saved to {model_path}")

    # [Module 3 Integration] Also sync backend/models/rf_model.joblib if that directory exists
    backend_models_dir = os.path.join(current_dir, '..', '..', 'models')
    if os.path.isdir(backend_models_dir):
        mirror_path = os.path.join(backend_models_dir, 'rf_model.joblib')
        joblib.dump(rf, mirror_path)
        print(f"Mirrored model saved to {mirror_path}")

if __name__ == "__main__":
    train_central_brain()
