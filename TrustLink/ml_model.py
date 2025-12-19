"""
Machine Learning Model for Phishing Detection
Random Forest classifier with Cross-Validation and Feature Selection
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split, cross_val_score, StratifiedKFold
from sklearn.ensemble import RandomForestClassifier
from sklearn.feature_selection import SelectKBest, chi2, mutual_info_classif
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import joblib
import os
from urllib.parse import urlparse
import re
import warnings

warnings.filterwarnings('ignore')


class PhishingDetector:
    def __init__(self):
        self.model = None
        self.feature_selector = None
        self.selected_features = None
        self.model_path = 'models/phishing_model.pkl'
        self.selector_path = 'models/feature_selector.pkl'

        # Create models directory if it doesn't exist
        if not os.path.exists('models'):
            os.makedirs('models')

    def extract_features(self, url):
        """Extract features from URL"""
        features = {}

        try:
            parsed = urlparse(url)

            features['url_length'] = len(url)
            features['hostname_length'] = len(parsed.netloc)
            features['num_dots'] = url.count('.')
            features['num_hyphens'] = url.count('-')
            features['num_underscores'] = url.count('_')
            features['num_slashes'] = url.count('/')
            features['num_questionmarks'] = url.count('?')
            features['num_equals'] = url.count('=')
            features['num_ats'] = url.count('@')
            features['num_ampersands'] = url.count('&')
            features['num_digits_in_hostname'] = sum(c.isdigit() for c in parsed.netloc)
            features['has_ip'] = 1 if re.search(r'\d+\.\d+\.\d+\.\d+', url) else 0
            features['has_https'] = 1 if url.startswith('https://') else 0
            features['num_subdomains'] = parsed.netloc.count('.') - 1 if parsed.netloc.count('.') > 0 else 0

            suspicious_words = ['login', 'signin', 'bank', 'account', 'update', 'verify',
                                'secure', 'ebay', 'paypal', 'confirm']
            features['has_suspicious_words'] = 1 if any(word in url.lower() for word in suspicious_words) else 0

            if '.' in parsed.netloc:
                subdomains = parsed.netloc.split('.')
                features['longest_subdomain_length'] = max(len(sub) for sub in subdomains)
            else:
                features['longest_subdomain_length'] = len(parsed.netloc)

            special_chars = set('!@#$%^&*()_+-=[]{}|;:,.<>?')
            features['num_special_chars'] = sum(c in special_chars for c in url)

        except Exception as e:
            print(f"Error extracting features: {e}")
            features = {f'feature_{i}': 0 for i in range(17)}

        return features

    def perform_feature_selection(self, X, y, k=12):
        """Select best features using Mutual Information"""
        print(f"\nFeature Selection - selecting best {k} features...")

        # Use Mutual Information
        selector = SelectKBest(mutual_info_classif, k=k)
        X_selected = selector.fit_transform(X, y)

        # Get selected feature names
        feature_names = [
            'url_length', 'hostname_length', 'num_dots', 'num_hyphens',
            'num_underscores', 'num_slashes', 'num_questionmarks', 'num_equals',
            'num_ats', 'num_ampersands', 'num_digits_in_hostname', 'has_ip',
            'has_https', 'num_subdomains', 'has_suspicious_words',
            'longest_subdomain_length', 'num_special_chars'
        ]

        selected_indices = selector.get_support(indices=True)
        selected_features = [feature_names[i] for i in selected_indices]

        print(f"Selected features:")
        for i, feat in enumerate(selected_features, 1):
            print(f"   {i}. {feat}")

        self.feature_selector = selector
        self.selected_features = selected_features

        return X_selected

    def cross_validate_model(self, X, y, cv=5):
        """Cross-Validation for model evaluation"""
        print(f"\nCross-Validation ({cv}-fold)...")

        # Use StratifiedKFold to maintain class distribution
        skf = StratifiedKFold(n_splits=cv, shuffle=True, random_state=42)

        # Evaluate model
        scores = cross_val_score(
            self.model, X, y,
            cv=skf,
            scoring='accuracy',
            n_jobs=-1
        )

        print(f"Cross-Validation results:")
        print(f"   Accuracy per fold: {[f'{s * 100:.2f}%' for s in scores]}")
        print(f"   Mean accuracy: {scores.mean() * 100:.2f}%")
        print(f"   Std deviation: ±{scores.std() * 100:.2f}%")

        return scores

    def train_model(self, dataset_path='datasets/dataset_phishing.csv', use_feature_selection=True):
        """Train the model"""
        print("=" * 60)
        print("Training Machine Learning Model")
        print("=" * 60)

        try:
            # Load data
            print(f"\nLoading data from: {dataset_path}")
            df = pd.read_csv(dataset_path)

            print(f"Total rows: {len(df)}")

            # Check for label column
            label_column = None
            if 'label' in df.columns:
                label_column = 'label'
            elif 'status' in df.columns:
                label_column = 'status'
            elif 'class' in df.columns:
                label_column = 'class'
            else:
                print("Error: No label column found!")
                return None

            print(f"Label column: {label_column}")

            # Check for URL column
            if 'url' not in df.columns:
                print("Error: Dataset must contain 'url' column")
                return None

            # Convert text labels to numeric
            if df[label_column].dtype == 'object':
                print("Converting text labels to numeric...")
                df[label_column] = df[label_column].apply(
                    lambda x: 1 if 'phish' in str(x).lower() or 'malicious' in str(x).lower()
                    else 0
                )

            # Display data distribution
            print(f"\nData distribution:")
            label_counts = df[label_column].value_counts()
            print(f"   Safe (0): {label_counts.get(0, 0)}")
            print(f"   Phishing (1): {label_counts.get(1, 0)}")

            # Extract features
            features_list = []
            labels = []

            print("\nExtracting features...")
            total_rows = len(df)

            for idx, row in df.iterrows():
                try:
                    url = str(row['url']).strip()

                    if not url or url == 'nan':
                        continue

                    label = int(row[label_column])

                    features = self.extract_features(url)
                    features_list.append(list(features.values()))
                    labels.append(label)

                    if (idx + 1) % 1000 == 0:
                        percentage = ((idx + 1) / total_rows) * 100
                        print(f"   Processing: {idx + 1}/{total_rows} ({percentage:.1f}%)")

                except Exception as e:
                    continue

            print(f"\nProcessed {len(features_list)} URLs successfully")

            if len(features_list) == 0:
                print("Error: No features extracted!")
                return None

            # Convert to numpy arrays
            X = np.array(features_list)
            y = np.array(labels)

            # Feature Selection (optional)
            if use_feature_selection:
                X = self.perform_feature_selection(X, y, k=12)

            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            print(f"\nData split:")
            print(f"   Training: {len(X_train)} samples")
            print(f"   Testing: {len(X_test)} samples")

            # Train model
            print("\nTraining model...")
            self.model = RandomForestClassifier(
                n_estimators=150,
                max_depth=25,
                min_samples_split=5,
                min_samples_leaf=2,
                random_state=42,
                n_jobs=-1,
                verbose=0
            )

            self.model.fit(X_train, y_train)
            print("   Training complete!")

            # Cross-Validation
            cv_scores = self.cross_validate_model(X_train, y_train, cv=5)

            # Evaluate on test set
            print("\nEvaluating on test set...")
            y_pred = self.model.predict(X_test)
            accuracy = accuracy_score(y_test, y_pred)

            print(f"\n{'=' * 60}")
            print(f"Training Results")
            print(f"{'=' * 60}")
            print(f"Test Set Accuracy: {accuracy * 100:.2f}%")
            print(f"Cross-Validation Mean: {cv_scores.mean() * 100:.2f}%")
            print("\nDetailed Classification Report:")
            print(classification_report(y_test, y_pred,
                                        target_names=['Safe', 'Phishing'],
                                        digits=4))

            # Confusion Matrix
            print("Confusion Matrix:")
            cm = confusion_matrix(y_test, y_pred)
            print(cm)
            print(f"   True Negatives: {cm[0][0]}")
            print(f"   False Positives: {cm[0][1]}")
            print(f"   False Negatives: {cm[1][0]}")
            print(f"   True Positives: {cm[1][1]}")

            # Save model
            self.save_model()
            print(f"\nModel saved to: {self.model_path}")
            if self.feature_selector:
                joblib.dump(self.feature_selector, self.selector_path)
                print(f"Feature Selector saved to: {self.selector_path}")
            print(f"{'=' * 60}\n")

            return accuracy

        except FileNotFoundError:
            print(f"Error: File not found: {dataset_path}")
            return None
        except Exception as e:
            print(f"Error during training: {e}")
            import traceback
            traceback.print_exc()
            return None

    def predict(self, url):
        """Predict if URL is phishing"""
        if self.model is None:
            self.load_model()

        if self.model is None:
            return {
                'is_phishing': False,
                'confidence': 0.0,
                'safe_confidence': 0.0,
                'error': 'Model not available'
            }

        try:
            # Extract features
            features = self.extract_features(url)
            X = np.array([list(features.values())])

            # Apply Feature Selection if exists
            if self.feature_selector is not None:
                X = self.feature_selector.transform(X)

            # Predict
            prediction = self.model.predict(X)[0]
            probability = self.model.predict_proba(X)[0]

            return {
                'is_phishing': bool(prediction == 1),
                'confidence': float(probability[1]),
                'safe_confidence': float(probability[0]),
                'features': features
            }

        except Exception as e:
            print(f"Prediction error: {e}")
            return {
                'is_phishing': False,
                'confidence': 0.0,
                'safe_confidence': 0.0,
                'error': str(e)
            }

    def calculate_risk_score(self, url):
        """Calculate risk score from 0-100"""
        result = self.predict(url)

        if 'error' in result:
            return {
                'risk_score': 0,
                'risk_level': 'Unknown',
                'message': result['error']
            }

        risk_score = result['confidence'] * 100

        if risk_score < 20:
            risk_level = 'Safe'
            color = 'green'
        elif risk_score < 40:
            risk_level = 'Low'
            color = 'blue'
        elif risk_score < 60:
            risk_level = 'Medium'
            color = 'yellow'
        elif risk_score < 80:
            risk_level = 'High'
            color = 'orange'
        else:
            risk_level = 'Critical'
            color = 'red'

        return {
            'risk_score': round(risk_score, 2),
            'risk_level': risk_level,
            'color': color,
            'is_phishing': result['is_phishing'],
            'confidence': result['confidence']
        }

    def save_model(self):
        """Save model to file"""
        if self.model is not None:
            joblib.dump(self.model, self.model_path)

    def load_model(self):
        """Load model from file"""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
                print(f"Model loaded from: {self.model_path}")

                # Load Feature Selector if exists
                if os.path.exists(self.selector_path):
                    self.feature_selector = joblib.load(self.selector_path)
                    print(f"Feature Selector loaded from: {self.selector_path}")
            except Exception as e:
                print(f"Error loading model: {e}")
        else:
            print("Warning: Model not found. Please train first.")


# Direct execution
if __name__ == '__main__':
    detector = PhishingDetector()

    # Train model
    accuracy = detector.train_model(use_feature_selection=True)

    if accuracy:
        # Test model
        test_urls = [
            'https://www.google.com',
            'https://www.facebook.com',
            'http://secure-paypal-verify-account.com',
            'https://github.com',
            'http://192.168.1.1/login.php',
            'http://apple-account-verify-security.com'
        ]

        print("=" * 60)
        print("Testing Model on Sample URLs")
        print("=" * 60 + "\n")

        for i, url in enumerate(test_urls, 1):
            result = detector.predict(url)
            risk = detector.calculate_risk_score(url)

            print(f"{i}. URL: {url}")

            if result['is_phishing']:
                print(f"   Status: Phishing WARNING")
            else:
                print(f"   Status: Safe")

            print(f"   Confidence: {result['confidence'] * 100:.2f}%")
            print(f"   Risk Score: {risk['risk_score']}/100 ({risk['risk_level']})")
            print()

        print("=" * 60)
        print("Testing Complete")
        print("=" * 60)
    else:
        print("\nTraining failed.")