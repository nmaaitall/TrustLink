"""
Ensemble Model
Combines Random Forest and Deep Learning models for improved accuracy
"""

from ml_model import PhishingDetector as RFDetector
from deep_learning_model import DeepPhishingDetector as DLDetector
import numpy as np


class EnsemblePhishingDetector:
    """
    Ensemble model combining:
    - Random Forest (70% weight)
    - Deep Learning (30% weight)
    """

    def __init__(self):
        print("Loading Ensemble models...")

        # Load Random Forest
        self.rf_model = RFDetector()
        self.rf_model.load_model()

        # Load Deep Learning
        self.dl_model = DLDetector()
        self.dl_model.load_model()

        # Model weights (adjustable)
        self.rf_weight = 0.7  # Random Forest - faster and slightly more accurate
        self.dl_weight = 0.3  # Deep Learning - deeper analysis

        print("Models loaded successfully\n")

    def predict(self, url):
        """
        Predict using ensemble method

        Args:
            url: URL to analyze

        Returns:
            dict: Prediction results with confidence scores
        """
        try:
            # Random Forest prediction
            rf_result = self.rf_model.predict(url)
            rf_confidence = rf_result.get('confidence', 0)

            # Deep Learning prediction
            dl_result = self.dl_model.predict(url)
            dl_confidence = dl_result.get('confidence', 0)

            # Calculate weighted average confidence
            ensemble_confidence = (rf_confidence * self.rf_weight) + (dl_confidence * self.dl_weight)

            # Final decision
            is_phishing = ensemble_confidence > 0.5

            return {
                'is_phishing': is_phishing,
                'confidence': ensemble_confidence,
                'safe_confidence': 1 - ensemble_confidence,
                'rf_confidence': rf_confidence,
                'dl_confidence': dl_confidence,
                'model': 'Ensemble (RF + DL)'
            }

        except Exception as e:
            print(f"Ensemble error: {e}")
            # Fallback to Random Forest only
            return self.rf_model.predict(url)

    def calculate_risk_score(self, url):
        """
        Calculate risk score using ensemble

        Args:
            url: URL to analyze

        Returns:
            dict: Risk assessment with score and level
        """
        result = self.predict(url)

        if 'error' in result:
            return {
                'risk_score': 0,
                'risk_level': 'Unknown',
                'color': 'gray'
            }

        # Calculate risk score (0-100)
        risk_score = result['confidence'] * 100

        # Determine risk level
        if risk_score < 20:
            risk_level, color = 'Safe', 'green'
        elif risk_score < 40:
            risk_level, color = 'Low', 'blue'
        elif risk_score < 60:
            risk_level, color = 'Medium', 'yellow'
        elif risk_score < 80:
            risk_level, color = 'High', 'orange'
        else:
            risk_level, color = 'Critical', 'red'

        return {
            'risk_score': round(risk_score, 2),
            'risk_level': risk_level,
            'color': color,
            'is_phishing': result['is_phishing'],
            'confidence': result['confidence'],
            'rf_confidence': result.get('rf_confidence', 0),
            'dl_confidence': result.get('dl_confidence', 0)
        }

    def get_model_agreement(self, url):
        """
        Check if both models agree on prediction

        Args:
            url: URL to analyze

        Returns:
            dict: Agreement status and individual predictions
        """
        rf_result = self.rf_model.predict(url)
        dl_result = self.dl_model.predict(url)

        rf_phishing = rf_result.get('is_phishing', False)
        dl_phishing = dl_result.get('is_phishing', False)

        agreement = rf_phishing == dl_phishing

        return {
            'agree': agreement,
            'rf_says': 'phishing' if rf_phishing else 'safe',
            'dl_says': 'phishing' if dl_phishing else 'safe',
            'confidence_level': 'high' if agreement else 'medium'
        }


# Testing
if __name__ == '__main__':
    detector = EnsemblePhishingDetector()

    test_urls = [
        'https://www.google.com',
        'https://www.facebook.com',
        'http://secure-paypal-verify-account.com',
        'https://github.com',
        'http://192.168.1.1/login.php',
        'http://apple-account-verify-security.com'
    ]

    print("=" * 70)
    print("Testing Ensemble Model (RF + Deep Learning)")
    print("=" * 70 + "\n")

    for i, url in enumerate(test_urls, 1):
        result = detector.predict(url)
        risk = detector.calculate_risk_score(url)
        agreement = detector.get_model_agreement(url)

        print(f"{i}. URL: {url}")

        if result['is_phishing']:
            print(f"   Status: Phishing WARNING")
        else:
            print(f"   Status: Safe")

        print(f"   Ensemble Confidence: {result['confidence'] * 100:.2f}%")
        print(f"   Random Forest: {result['rf_confidence'] * 100:.2f}%")
        print(f"   Deep Learning: {result['dl_confidence'] * 100:.2f}%")
        print(f"   Risk Score: {risk['risk_score']}/100 ({risk['risk_level']})")
        print(f"   Models Agree: {'Yes' if agreement['agree'] else 'No'}")
        print()

    print("=" * 70)
    print("Testing Complete")
    print("=" * 70)