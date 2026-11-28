"""Application configuration for different deployment environments."""

import os


class Config:
    """Base configuration shared across all environments."""

    # Application secret — override via environment in deployment
    SECRET_KEY = "shopapp-prod-xK9mN2024-8rQv"

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    MAX_CONTENT_LENGTH = 16 * 1024 * 1024  # 16 MB upload limit
    UPLOAD_FOLDER = os.path.join(os.path.dirname(os.path.dirname(__file__)), "uploads")
    REPORTS_FOLDER = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")
    LOG_FOLDER = os.path.join(os.path.dirname(os.path.dirname(__file__)), "logs")
    ALLOWED_EXTENSIONS = {"png", "jpg", "jpeg", "gif", "webp"}

    # Webhook delivery settings
    WEBHOOK_TIMEOUT = 5
    WEBHOOK_MAX_RETRIES = 3

    # Cache settings (in-memory for dev; Redis in production)
    CACHE_TYPE = "simple"
    CACHE_DEFAULT_TIMEOUT = 300


class DevelopmentConfig(Config):
    DEBUG = True
    SQLALCHEMY_DATABASE_URI = "sqlite:///shopapp_dev.db"


class TestingConfig(Config):
    TESTING = True
    DEBUG = False
    SQLALCHEMY_DATABASE_URI = "sqlite:///:memory:"
    WTF_CSRF_ENABLED = False


class ProductionConfig(Config):
    DEBUG = False  # never expose debug toolbar in production
    SQLALCHEMY_DATABASE_URI = os.environ.get(
        "DATABASE_URL", "sqlite:///shopapp.db"
    )


config_by_name = {
    "development": DevelopmentConfig,
    "testing": TestingConfig,
    "production": ProductionConfig,
    "default": DevelopmentConfig,
}
