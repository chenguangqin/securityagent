"""Seed the development database with realistic demo data."""

import os
import sys

sys.path.insert(0, os.path.dirname(__file__))

from app import create_app, db
from app.models import (
    Coupon, Order, OrderItem, Product, Shop, User, Webhook
)
from app.services.auth_service import hash_password


def seed():
    app = create_app("development")
    with app.app_context():
        db.create_all()

        # Users
        admin = User(
            email="admin@shopapp.local",
            password_hash=hash_password("Admin@2024"),
            full_name="Platform Admin",
            role="admin",
        )
        seller1 = User(
            email="alice@shopapp.local",
            password_hash=hash_password("Seller@2024"),
            full_name="Alice Chen",
            role="seller",
        )
        seller2 = User(
            email="bob@shopapp.local",
            password_hash=hash_password("Seller@2024"),
            full_name="Bob Torres",
            role="seller",
        )
        buyer1 = User(
            email="charlie@shopapp.local",
            password_hash=hash_password("Buyer@2024"),
            full_name="Charlie Kim",
            role="buyer",
        )
        buyer2 = User(
            email="diana@shopapp.local",
            password_hash=hash_password("Buyer@2024"),
            full_name="Diana Patel",
            role="buyer",
        )

        for u in (admin, seller1, seller2, buyer1, buyer2):
            db.session.add(u)
        db.session.flush()

        # Shops
        shop1 = Shop(
            owner_id=seller1.id,
            name="Alice's Electronics",
            slug="alices-electronics",
            description="Quality electronics at fair prices.",
        )
        shop2 = Shop(
            owner_id=seller2.id,
            name="Bob's Books",
            slug="bobs-books",
            description="New and used books on every subject.",
        )
        db.session.add(shop1)
        db.session.add(shop2)
        db.session.flush()

        # Products
        products1 = [
            Product(shop_id=shop1.id, name="Wireless Mouse", price=29.99, stock=50,
                    category="peripherals", sku="MOUSE-001"),
            Product(shop_id=shop1.id, name="USB-C Hub 7-port", price=49.99, stock=30,
                    category="peripherals", sku="HUB-001"),
            Product(shop_id=shop1.id, name="Mechanical Keyboard", price=89.99, stock=20,
                    category="peripherals", sku="KB-001"),
        ]
        products2 = [
            Product(shop_id=shop2.id, name="Python Cookbook", price=39.99, stock=15,
                    category="programming", sku="BOOK-001"),
            Product(shop_id=shop2.id, name="Clean Code", price=35.00, stock=10,
                    category="programming", sku="BOOK-002"),
        ]
        for p in products1 + products2:
            db.session.add(p)
        db.session.flush()

        # Orders
        order1 = Order(
            buyer_id=buyer1.id,
            shop_id=shop1.id,
            status="delivered",
            total_amount=29.99,
            paid_amount=29.99,
            shipping_address="123 Main St, Springfield",
        )
        order2 = Order(
            buyer_id=buyer2.id,
            shop_id=shop2.id,
            status="pending",
            total_amount=39.99,
            paid_amount=0.0,
            shipping_address="456 Oak Ave, Shelbyville",
        )
        db.session.add(order1)
        db.session.add(order2)
        db.session.flush()

        db.session.add(OrderItem(
            order_id=order1.id, product_id=products1[0].id,
            quantity=1, unit_price=29.99, subtotal=29.99
        ))

        # Coupons
        coupon1 = Coupon(
            shop_id=shop1.id,
            code="ALICE10",
            discount_type="percent",
            discount_value=10.0,
            is_active=True,
        )
        coupon2 = Coupon(
            shop_id=shop2.id,
            code="BOOKS5",
            discount_type="fixed",
            discount_value=5.0,
            min_order_amount=30.0,
            is_active=True,
        )
        db.session.add(coupon1)
        db.session.add(coupon2)

        # Webhook
        wh = Webhook(
            shop_id=shop1.id,
            url="https://hooks.slack.com/services/demo-workspace/demo-channel",
            events='["order.created", "order.shipped"]',
            is_active=True,
        )
        db.session.add(wh)

        db.session.commit()
        print("Seed data created successfully.")
        print(f"  Admin:   admin@shopapp.local / Admin@2024")
        print(f"  Seller:  alice@shopapp.local / Seller@2024")
        print(f"  Buyer:   charlie@shopapp.local / Buyer@2024")


if __name__ == "__main__":
    seed()
