"""
Deep Learning Model for Phishing Detection
PyTorch-based neural network classifier
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from sklearn.preprocessing import StandardScaler
from sklearn.metrics import accuracy_score, classification_report, confusion_matrix
import torch
import torch.nn as nn
import torch.optim as optim
from torch.utils.data import DataLoader, TensorDataset
import joblib
import os
from urllib.parse import urlparse
import re
import warnings

warnings.filterwarnings('ignore')


class PhishingNN(nn.Module):
    """Neural Network Architecture for Phishing Detection"""

    def __init__(self, input_dim):
        super(PhishingNN, self).__init__()

        self.network = nn.Sequential(
            # Layer 1
            nn.Linear(input_dim, 128),
            nn.BatchNorm1d(128),
            nn.ReLU(),
            nn.Dropout(0.3),

            # Layer 2
            nn.Linear(128, 64),
            nn.BatchNorm1d(64),
            nn.ReLU(),
            nn.Dropout(0.3),

            # Layer 3
            nn.Linear(64, 32),
            nn.BatchNorm1d(32),
            nn.ReLU(),
            nn.Dropout(0.2),

            # Layer 4
            nn.Linear(32, 16),
            nn.ReLU(),
            nn.Dropout(0.2),

            # Output Layer
            nn.Linear(16, 1),
            nn.Sigmoid()
        )

    def forward(self, x):
        return self.network(x)


class DeepPhishingDetector:
    def __init__(self):
        self.model = None
        self.scaler = None
        self.device = torch.device('cuda' if torch.cuda.is_available() else 'cpu')
        self.model_path = 'models/deep_model.pth'
        self.scaler_path = 'models/scaler.pkl'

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
            features = {f'feature_{i}': 0 for i in range(17)}

        return features

    def train_model(self, dataset_path='datasets/dataset_phishing.csv', epochs=30, batch_size=64):
        """Train Deep Learning Model"""
        print("=" * 70)
        print("Training Deep Learning Model (PyTorch)")
        print("=" * 70)
        print(f"Device: {self.device}")

        try:
            # Load data
            print(f"\nLoading data from: {dataset_path}")
            df = pd.read_csv(dataset_path)
            print(f"Total rows: {len(df)}")

            # Check for label column
            label_column = 'status' if 'status' in df.columns else 'label'

            if 'url' not in df.columns:
                print("Error: Dataset must contain 'url' column")
                return None

            # Convert labels
            if df[label_column].dtype == 'object':
                df[label_column] = df[label_column].apply(
                    lambda x: 1 if 'phish' in str(x).lower() else 0
                )

            # Extract features
            features_list = []
            labels = []

            print("\nExtracting features...")

            for idx, row in df.iterrows():
                try:
                    url = str(row['url']).strip()
                    if not url or url == 'nan':
                        continue

                    label = int(row[label_column])
                    features = self.extract_features(url)
                    features_list.append(list(features.values()))
                    labels.append(label)

                    if (idx + 1) % 2000 == 0:
                        print(f"   Processing: {idx + 1}/{len(df)} ({(idx + 1) / len(df) * 100:.1f}%)")

                except:
                    continue

            print(f"\nProcessed {len(features_list)} URLs")

            # Convert to numpy
            X = np.array(features_list, dtype=np.float32)
            y = np.array(labels, dtype=np.float32)

            # Normalization
            print("\nNormalizing features...")
            self.scaler = StandardScaler()
            X = self.scaler.fit_transform(X)

            # Split data
            X_train, X_test, y_train, y_test = train_test_split(
                X, y, test_size=0.2, random_state=42, stratify=y
            )

            print(f"\nData split:")
            print(f"   Training: {len(X_train)}")
            print(f"   Testing: {len(X_test)}")

            # Convert to PyTorch tensors
            X_train_tensor = torch.FloatTensor(X_train)
            y_train_tensor = torch.FloatTensor(y_train).reshape(-1, 1)
            X_test_tensor = torch.FloatTensor(X_test)
            y_test_tensor = torch.FloatTensor(y_test).reshape(-1, 1)

            # DataLoader
            train_dataset = TensorDataset(X_train_tensor, y_train_tensor)
            train_loader = DataLoader(train_dataset, batch_size=batch_size, shuffle=True)

            # Build model
            print("\nBuilding neural network...")
            self.model = PhishingNN(input_dim=X_train.shape[1]).to(self.device)

            # Loss & Optimizer
            criterion = nn.BCELoss()
            optimizer = optim.Adam(self.model.parameters(), lr=0.001)
            scheduler = optim.lr_scheduler.ReduceLROnPlateau(optimizer, patience=5, factor=0.5)

            # Training
            print(f"\nTraining ({epochs} epochs)...")
            print("=" * 70)

            best_accuracy = 0

            for epoch in range(epochs):
                self.model.train()
                total_loss = 0

                for batch_X, batch_y in train_loader:
                    batch_X, batch_y = batch_X.to(self.device), batch_y.to(self.device)

                    optimizer.zero_grad()
                    outputs = self.model(batch_X)
                    loss = criterion(outputs, batch_y)
                    loss.backward()
                    optimizer.step()

                    total_loss += loss.item()

                # Validation
                self.model.eval()
                with torch.no_grad():
                    X_test_dev = X_test_tensor.to(self.device)
                    y_test_dev = y_test_tensor.to(self.device)

                    test_outputs = self.model(X_test_dev)
                    test_loss = criterion(test_outputs, y_test_dev)

                    test_predictions = (test_outputs > 0.5).float()
                    test_accuracy = (test_predictions == y_test_dev).float().mean().item()

                scheduler.step(test_loss)

                if test_accuracy > best_accuracy:
                    best_accuracy = test_accuracy

                if (epoch + 1) % 5 == 0:
                    print(
                        f"Epoch [{epoch + 1}/{epochs}] - Loss: {total_loss / len(train_loader):.4f} - Test Acc: {test_accuracy * 100:.2f}%")

            # Final evaluation
            print("\nFinal evaluation...")
            self.model.eval()
            with torch.no_grad():
                X_test_dev = X_test_tensor.to(self.device)
                final_outputs = self.model(X_test_dev).cpu().numpy()
                y_pred = (final_outputs > 0.5).astype(int).flatten()

            accuracy = accuracy_score(y_test, y_pred)

            print(f"\n{'=' * 70}")
            print(f"Deep Learning Results")
            print(f"{'=' * 70}")
            print(f"Model Accuracy: {accuracy * 100:.2f}%")
            print(f"Best Training Accuracy: {best_accuracy * 100:.2f}%")

            print("\nClassification Report:")
            print(classification_report(y_test, y_pred,
                                        target_names=['Safe', 'Phishing'],
                                        digits=4))

            print("\nConfusion Matrix:")
            cm = confusion_matrix(y_test, y_pred)
            print(cm)

            # Save model
            self.save_model()
            print(f"\nModel saved to: {self.model_path}")
            print(f"{'=' * 70}\n")

            return accuracy

        except Exception as e:
            print(f"Error: {e}")
            import traceback
            traceback.print_exc()
            return None

    def predict(self, url):
        """Predict if URL is phishing"""
        if self.model is None:
            self.load_model()

        if self.model is None:
            return {'is_phishing': False, 'confidence': 0.0, 'error': 'Model not available'}

        try:
            features = self.extract_features(url)
            X = np.array([list(features.values())], dtype=np.float32)

            if self.scaler:
                X = self.scaler.transform(X)

            X_tensor = torch.FloatTensor(X).to(self.device)

            self.model.eval()
            with torch.no_grad():
                prediction_prob = self.model(X_tensor).cpu().numpy()[0][0]

            prediction = 1 if prediction_prob > 0.5 else 0

            return {
                'is_phishing': bool(prediction == 1),
                'confidence': float(prediction_prob),
                'safe_confidence': float(1 - prediction_prob)
            }

        except Exception as e:
            return {'is_phishing': False, 'confidence': 0.0, 'error': str(e)}

    def calculate_risk_score(self, url):
        """Calculate risk score from 0-100"""
        result = self.predict(url)

        if 'error' in result:
            return {'risk_score': 0, 'risk_level': 'Unknown'}

        risk_score = result['confidence'] * 100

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
            'confidence': result['confidence']
        }

    def save_model(self):
        """Save model and scaler"""
        if self.model:
            torch.save(self.model.state_dict(), self.model_path)
        if self.scaler:
            joblib.dump(self.scaler, self.scaler_path)

    def load_model(self):
        """Load model and scaler"""
        if os.path.exists(self.model_path):
            try:
                self.model = PhishingNN(input_dim=17).to(self.device)
                self.model.load_state_dict(torch.load(self.model_path, map_location=self.device))
                self.model.eval()
                print("Deep Learning Model loaded successfully")

                if os.path.exists(self.scaler_path):
                    self.scaler = joblib.load(self.scaler_path)
            except Exception as e:
                print(f"Error loading model: {e}")


if __name__ == '__main__':
    detector = DeepPhishingDetector()
    accuracy = detector.train_model(epochs=30, batch_size=64)

    if accuracy:
        test_urls = [
            'https://www.google.com',
            'http://secure-paypal-verify-account.com',
            'https://github.com',
            'http://192.168.1.1/login.php'
        ]

        print("=" * 70)
        print("Testing Deep Learning Model")
        print("=" * 70 + "\n")

        for i, url in enumerate(test_urls, 1):
            result = detector.predict(url)
            risk = detector.calculate_risk_score(url)

            print(f"{i}. URL: {url}")
            print(f"   Status: {'Phishing' if result['is_phishing'] else 'Safe'}")
            print(f"   Confidence: {result['confidence'] * 100:.2f}%")
            print(f"   Risk Score: {risk['risk_score']}/100\n")
