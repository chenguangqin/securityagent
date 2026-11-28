"""pytest configuration and shared fixtures."""

import pytest
import sys
import os

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

from app import create_app, db as _db


@pytest.fixture(scope="session")
def app():
    application = create_app("testing")
    return application


@pytest.fixture(scope="function")
def client(app):
    with app.app_context():
        _db.create_all()
        yield app.test_client()
        _db.session.remove()
        _db.drop_all()


@pytest.fixture(scope="function")
def seed(app, client):
    """Seed a minimal set of test data; returns plain dicts with IDs."""
    with app.app_context():
        from app.services.auth_service import hash_password
        from app.models import User, Shop, Product, Order, Coupon

        buyer = User(email="buyer@example.com", password_hash=hash_password("pass"),
                     full_name="Alice Buyer", role="buyer")
        buyer2 = User(email="buyer2@example.com", password_hash=hash_password("pass"),
                      full_name="Bob Buyer", role="buyer")
        seller = User(email="seller@example.com", password_hash=hash_password("pass"),
                      full_name="Carol Seller", role="seller")
        admin = User(email="admin@example.com", password_hash=hash_password("pass"),
                     full_name="Dave Admin", role="admin")

        for u in (buyer, buyer2, seller, admin):
            _db.session.add(u)
        _db.session.flush()

        shop = Shop(owner_id=seller.id, name="Carol's Shop", slug="carols-shop")
        shop2 = Shop(owner_id=seller.id, name="Carol's Second Shop", slug="carols-shop-2")
        _db.session.add(shop)
        _db.session.add(shop2)
        _db.session.flush()

        product = Product(shop_id=shop.id, name="Widget", price=10.0, stock=100)
        _db.session.add(product)
        _db.session.flush()

        order = Order(buyer_id=buyer.id, shop_id=shop.id, total_amount=10.0,
                      paid_amount=10.0, status="delivered")
        order2 = Order(buyer_id=buyer2.id, shop_id=shop.id, total_amount=20.0,
                       paid_amount=20.0, status="delivered")
        _db.session.add(order)
        _db.session.add(order2)

        coupon = Coupon(shop_id=shop.id, code="SAVE10", discount_type="percent",
                        discount_value=10.0, is_active=True)
        _db.session.add(coupon)
        _db.session.commit()

        return {
            "buyer_id": buyer.id, "buyer_email": buyer.email,
            "buyer2_id": buyer2.id,
            "seller_id": seller.id,
            "admin_id": admin.id,
            "shop_id": shop.id, "shop2_id": shop2.id,
            "product_id": product.id,
            "order_id": order.id, "order2_id": order2.id,
            "coupon_id": coupon.id,
        }
