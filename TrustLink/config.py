"""
Application Configuration
"""

import os
from dotenv import load_dotenv

# Load environment variables from .env file
load_dotenv()


class Config:
    """Base configuration"""

    # Flask secret key (important for security)
    SECRET_KEY = os.getenv('SECRET_KEY', 'dev-secret-key-change-in-production-please')

    # Google Safe Browsing API Key
    GOOGLE_API_KEY = os.getenv('GOOGLE_API_KEY', '')

    # Database path
    DATABASE_PATH = os.getenv('DATABASE_PATH', 'trustlink.db')

    # Flask settings
    DEBUG = os.getenv('FLASK_DEBUG', 'True').lower() == 'true'
    TESTING = False

    # Session settings
    SESSION_COOKIE_SECURE = False  # Set to True in production with HTTPS
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = 'Lax'

    # Security settings
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16MB max upload

    # ML model paths
    ML_MODEL_PATH = 'models/phishing_model.pkl'
    DL_MODEL_PATH = 'models/deep_model.pth'
    SCALER_PATH = 'models/scaler.pkl'
    FEATURE_SELECTOR_PATH = 'models/feature_selector.pkl'

    # NLP settings
    NLP_TIMEOUT = 10  # seconds
    NLP_MAX_TEXT_LENGTH = 50000  # maximum text length

    # Scan settings
    SCAN_TIMEOUT = 30  # seconds

    @staticmethod
    def init_app(app):
        """Initialize application with config"""
        pass


class DevelopmentConfig(Config):
    """Development configuration"""
    DEBUG = True
    TESTING = False


class ProductionConfig(Config):
    """Production configuration"""
    DEBUG = False
    TESTING = False
    SESSION_COOKIE_SECURE = True


class TestingConfig(Config):
    """Testing configuration"""
    DEBUG = True
    TESTING = True
    DATABASE_PATH = ':memory:'  # Use in-memory database


# Configuration mapping
config = {
    'development': DevelopmentConfig,
    'production': ProductionConfig,
    'testing': TestingConfig,
    'default': DevelopmentConfig
}