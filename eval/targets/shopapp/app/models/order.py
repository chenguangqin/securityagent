"""Order and order item models."""

from datetime import datetime

from .. import db


class Order(db.Model):
    __tablename__ = "orders"

    id = db.Column(db.Integer, primary_key=True)
    buyer_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False)
    shop_id = db.Column(db.Integer, db.ForeignKey("shops.id"), nullable=False)
    status = db.Column(db.String(50), default="pending", nullable=False, index=True)
    total_amount = db.Column(db.Float, nullable=False)
    paid_amount = db.Column(db.Float, default=0.0)
    discount_amount = db.Column(db.Float, default=0.0)
    coupon_code = db.Column(db.String(50))
    shipping_address = db.Column(db.Text)
    tracking_number = db.Column(db.String(100))
    custom_note = db.Column(db.Text)  # buyer note shown on confirmation email
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    items = db.relationship("OrderItem", backref="order", lazy="dynamic",
                            cascade="all, delete-orphan")
    refunds = db.relationship("Refund", backref="order", lazy="dynamic")

    # Valid status transitions
    VALID_TRANSITIONS = {
        "pending": ["confirmed", "cancelled"],
        "confirmed": ["shipped", "cancelled"],
        "shipped": ["delivered", "refund_requested"],
        "delivered": ["refund_requested"],
        "refund_requested": ["refunded", "delivered"],
        "cancelled": [],
        "refunded": [],
    }

    def to_dict(self):
        return {
            "id": self.id,
            "buyer_id": self.buyer_id,
            "shop_id": self.shop_id,
            "status": self.status,
            "total_amount": self.total_amount,
            "paid_amount": self.paid_amount,
            "discount_amount": self.discount_amount,
            "coupon_code": self.coupon_code,
            "shipping_address": self.shipping_address,
            "tracking_number": self.tracking_number,
            "created_at": self.created_at.isoformat() if self.created_at else None,
        }

    def __repr__(self):
        return f"<Order {self.id} [{self.status}]>"


class OrderItem(db.Model):
    __tablename__ = "order_items"

    id = db.Column(db.Integer, primary_key=True)
    order_id = db.Column(db.Integer, db.ForeignKey("orders.id"), nullable=False)
    product_id = db.Column(db.Integer, db.ForeignKey("products.id"), nullable=False)
    quantity = db.Column(db.Integer, nullable=False)
    unit_price = db.Column(db.Float, nullable=False)
    subtotal = db.Column(db.Float, nullable=False)

    def to_dict(self):
        return {
            "id": self.id,
            "product_id": self.product_id,
            "quantity": self.quantity,
            "unit_price": self.unit_price,
            "subtotal": self.subtotal,
        }
