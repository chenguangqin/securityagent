"""Webhook subscription model."""

from datetime import datetime

from .. import db


class Webhook(db.Model):
    __tablename__ = "webhooks"

    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey("shops.id"), nullable=False)
    url = db.Column(db.String(500), nullable=False)
    secret = db.Column(db.String(100))  # for HMAC signing of payloads
    events = db.Column(db.Text)  # JSON list of subscribed event types
    is_active = db.Column(db.Boolean, default=True)
    last_triggered = db.Column(db.DateTime)
    failure_count = db.Column(db.Integer, default=0)
    config_yaml = db.Column(db.Text)  # optional advanced config in YAML format
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    def to_dict(self):
        return {
            "id": self.id,
            "shop_id": self.shop_id,
            "url": self.url,
            "events": self.events,
            "is_active": self.is_active,
            "last_triggered": self.last_triggered.isoformat() if self.last_triggered else None,
        }

    def __repr__(self):
        return f"<Webhook {self.id} shop={self.shop_id}>"
