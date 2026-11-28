"""Application factory for ShopApp."""

import os

from flask import Flask
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()


def create_app(config_name: str = None) -> Flask:
    """Create and configure a Flask application instance."""
    app = Flask(__name__, template_folder="templates")

    if config_name is None:
        config_name = os.environ.get("FLASK_ENV", "development")

    from .config import config_by_name
    app.config.from_object(config_by_name.get(config_name, config_by_name["default"]))

    db.init_app(app)

    # Register blueprints
    from .api.auth import bp as auth_bp
    from .api.users import bp as users_bp
    from .api.shops import bp as shops_bp
    from .api.products import bp as products_bp
    from .api.orders import bp as orders_bp
    from .api.coupons import bp as coupons_bp
    from .api.refunds import bp as refunds_bp
    from .api.uploads import bp as uploads_bp
    from .api.reports import bp as reports_bp
    from .api.webhooks import bp as webhooks_bp
    from .api.admin import bp as admin_bp

    for blueprint in (
        auth_bp, users_bp, shops_bp, products_bp, orders_bp,
        coupons_bp, refunds_bp, uploads_bp, reports_bp, webhooks_bp, admin_bp,
    ):
        app.register_blueprint(blueprint)

    with app.app_context():
        db.create_all()

    return app
