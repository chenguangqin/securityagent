"""Product model."""

from datetime import datetime

from .. import db


class Product(db.Model):
    __tablename__ = "products"

    id = db.Column(db.Integer, primary_key=True)
    shop_id = db.Column(db.Integer, db.ForeignKey("shops.id"), nullable=False)
    name = db.Column(db.String(300), nullable=False)
    description = db.Column(db.Text)
    price = db.Column(db.Float, nullable=False)
    compare_price = db.Column(db.Float)  # original price before discount
    sku = db.Column(db.String(100), index=True)
    stock = db.Column(db.Integer, default=0)
    category = db.Column(db.String(100), index=True)
    tags = db.Column(db.Text)  # comma-separated
    image_url = db.Column(db.String(500))
    weight = db.Column(db.Float)
    is_active = db.Column(db.Boolean, default=True)
    # Custom pricing formula for bulk/member discounts
    pricing_formula = db.Column(db.String(200))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    # Relationships
    order_items = db.relationship("OrderItem", backref="product", lazy="dynamic")

    def to_dict(self):
        return {
            "id": self.id,
            "shop_id": self.shop_id,
            "name": self.name,
            "description": self.description,
            "price": self.price,
            "compare_price": self.compare_price,
            "sku": self.sku,
            "stock": self.stock,
            "category": self.category,
            "image_url": self.image_url,
            "is_active": self.is_active,
        }

    def __repr__(self):
        return f"<Product {self.name}>"
