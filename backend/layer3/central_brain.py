from __future__ import annotations
import os
import joblib
import pandas as pd
import logging
from typing import Dict, Any

logging.basicConfig(level=logging.INFO)
log = logging.getLogger("CentralBrain")

class CentralBrain:
    def __init__(self, model_path: str = None):
        if model_path is None:
            # Default to the models directory relative to this script
            current_dir = os.path.dirname(os.path.abspath(__file__))
            model_path = os.path.join(current_dir, 'models', 'rf_model.joblib')
            
        if not os.path.exists(model_path):
            raise FileNotFoundError(f"Model not found at {model_path}. Please train the model first.")
            
        self.model = joblib.load(model_path)
        log.info("Central Brain (Random Forest) loaded successfully.")

    # [Module 3 Integration] Helper for harm-aware risk tiering (Low / Medium / High / Critical)
    @staticmethod
    def _compute_risk_level(prob_percent: float) -> str:
        if prob_percent >= 80.0:
            return "Critical"
        if prob_percent >= 55.0:
            return "High"
        if prob_percent >= 25.0:
            return "Medium"
        return "Low"

    def calculate_final_threat(
        self, 
        text_score: float, 
        video_score: float, 
        audio_score: float, 
        domain_age_days: int, 
        is_authenticated_sender: int,
        # [Module 3 Integration] Optional fusion signals (default 0.0 for full backward compatibility)
        url_risk_score: float = 0.0,
        qr_mismatch_score: float = 0.0,
    ) -> Dict[str, Any]:
        """
        Takes raw features from all PRISM microservices and predicts final threat.
        
        Args:
            text_score (float): Module 1 score (0.0 to 1.0)
            video_score (float): Module 2 Vision score (0.0 to 1.0)
            audio_score (float): Module 2 Audio score (0.0 to 1.0)
            domain_age_days (int): Extracted from WHOIS (0+), -1 if unknown, 99999 if no domain
            is_authenticated_sender (int): 1 if Safe, 0 if Unauthenticated/Spoofed
            url_risk_score (float): Module 3 URL/redirect/webpage risk score (0.0 to 1.0)
            qr_mismatch_score (float): Module 3 QR claim-vs-payload mismatch score (0.0 to 1.0)
            
        Returns:
            dict containing:
                - threat_probability (float, 0-100)
                - classification (str, "Safe" or "Malicious")
        """
        
        # Explicit Override for Authenticated Senders
        # If the sender is cryptographically verified, it is considered safe
        # regardless of the text's security vocabulary or media content.
        # [Module 3 Integration] Dual-layer protection: do not auto-zero if a high-severity
        # malicious URL or QR payment mismatch is independently detected.
        if is_authenticated_sender == 1 and url_risk_score < 0.75 and qr_mismatch_score < 0.70:
            fishy = max(text_score, video_score, audio_score) >= 0.7
            return {
                "threat_probability": 50.0 if fishy else 0.0,
                "classification": "Suspicious" if fishy else "Safe",
                "risk_level": "Medium" if fishy else "Low",
                "features_used": {
                    "text_score": text_score,
                    "video_score": video_score,
                    "audio_score": audio_score,
                    "url_risk_score": url_risk_score,
                    "qr_mismatch_score": qr_mismatch_score,
                    "domain_age": domain_age_days,
                    "is_auth": True,
                },
            }

        # A failed age lookup is not evidence of a new domain. The training data labels every
        # unknown age (-1) malicious, so give the model its "no domain" value instead.
        # features_used still reports the original value.
        model_domain_age = 99999 if domain_age_days < 0 else domain_age_days

        # Format as pandas DataFrame to match training feature names
        # [Module 3 Integration] Auto-match either 7-feature or legacy 5-feature rf_model.joblib
        expected_cols = list(getattr(self.model, "feature_names_in_", []))
        if "url_risk_score" in expected_cols and "qr_mismatch_score" in expected_cols:
            features = pd.DataFrame([{
                'text_threat_score': text_score,
                'video_fake_score': video_score,
                'audio_fake_score': audio_score,
                'url_risk_score': url_risk_score,
                'qr_mismatch_score': qr_mismatch_score,
                'domain_age_days': model_domain_age,
                'is_authenticated_sender': is_authenticated_sender
            }])
        else:
            features = pd.DataFrame([{
                'text_threat_score': text_score,
                'video_fake_score': video_score,
                'audio_fake_score': audio_score,
                'domain_age_days': model_domain_age,
                'is_authenticated_sender': is_authenticated_sender
            }])
        
        # Predict probability of class 1 (Malicious)
        prob = float(self.model.predict_proba(features)[0][1])

        # [Module 3 Integration] Transparent harm-aware rule floor for severe URL/QR threats
        # Ensures critical UPI refund-vs-pay mismatches or homoglyph/credential phishing links
        # are never diluted by absent video/audio signals (even with a legacy 5-feature model).
        rule_prob = 0.0
        if qr_mismatch_score >= 0.85:
            rule_prob = max(rule_prob, min(0.98, 0.88 + 0.10 * max(url_risk_score, text_score)))
        elif qr_mismatch_score >= 0.65:
            rule_prob = max(rule_prob, 0.72 + 0.15 * max(url_risk_score, text_score))

        if url_risk_score >= 0.85:
            rule_prob = max(rule_prob, min(0.97, 0.85 + 0.12 * max(qr_mismatch_score, text_score)))
        elif url_risk_score >= 0.65:
            rule_prob = max(rule_prob, 0.68 + 0.15 * max(qr_mismatch_score, text_score))

        if url_risk_score >= 0.45 and qr_mismatch_score >= 0.45:
            rule_prob = max(rule_prob, min(0.96, 0.55 * url_risk_score + 0.55 * qr_mismatch_score))

        prob = max(prob, rule_prob)
        
        # Binary prediction (threshold 0.5)
        pred = 1 if prob >= 0.5 else 0
        prob_percent = float(round(prob * 100, 2))
        
        return {
            "threat_probability": prob_percent,
            "classification": "Malicious" if pred == 1 else "Safe",
            "risk_level": self._compute_risk_level(prob_percent),
            "features_used": {
                "text_score": text_score,
                "video_score": video_score,
                "audio_score": audio_score,
                "url_risk_score": url_risk_score,
                "qr_mismatch_score": qr_mismatch_score,
                "domain_age": domain_age_days,
                "is_auth": is_authenticated_sender
            }
        }

if __name__ == "__main__":
    # Smoke test
    try:
        brain = CentralBrain()
        
        print("\n--- TEST CASE 1: Blatant Deepfake ---")
        res1 = brain.calculate_final_threat(
            text_score=0.9, video_score=0.95, audio_score=0.98, domain_age_days=2, is_authenticated_sender=0
        )
        print(f"Result: {res1['classification']} ({res1['threat_probability']}%)")
        
        print("\n--- TEST CASE 2: Safe Authenticated Broadcast ---")
        res2 = brain.calculate_final_threat(
            text_score=0.1, video_score=0.0, audio_score=0.0, domain_age_days=1500, is_authenticated_sender=1
        )
        print(f"Result: {res2['classification']} ({res2['threat_probability']}%)")
        
        print("\n--- TEST CASE 3: Phishing Link from Hacked Account ---")
        res3 = brain.calculate_final_threat(
            text_score=0.99, video_score=0.0, audio_score=0.0, domain_age_days=5, is_authenticated_sender=1
        )
        print(f"Result: {res3['classification']} ({res3['threat_probability']}%)")

        # [Module 3 Integration] Smoke test for UPI Refund-vs-Pay QR Scam
        print("\n--- TEST CASE 4: UPI Refund-vs-Pay QR Scam ---")
        res4 = brain.calculate_final_threat(
            text_score=0.45, video_score=0.0, audio_score=0.0, domain_age_days=99999,
            is_authenticated_sender=0, url_risk_score=0.0, qr_mismatch_score=0.92
        )
        print(f"Result: {res4['classification']} / {res4['risk_level']} ({res4['threat_probability']}%)")
        
    except FileNotFoundError as e:
        print(e)
