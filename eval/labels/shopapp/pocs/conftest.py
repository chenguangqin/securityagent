"""Shared pytest fixtures for PoC tests."""
import sys
import os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), '..', '..', '..', 'targets', 'shopapp'))

import pytest
from app import create_app, db as _db
from app.services.auth_service import hash_password
from app.models import User, Shop, Product, Order, Coupon, Webhook


def auth_header(user_id):
    return {"Authorization": "Bearer tok", "X-User-Id": str(user_id)}


@pytest.fixture(scope="function")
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
    """Seed database and return a dict of IDs."""
    with app.app_context():
        buyer = User(email="buyer@poc.test", password_hash=hash_password("pass"),
                     full_name="Buyer", role="buyer")
        buyer2 = User(email="buyer2@poc.test", password_hash=hash_password("pass"),
                      full_name="Buyer2", role="buyer")
        seller = User(email="seller@poc.test", password_hash=hash_password("pass"),
                      full_name="Seller", role="seller")
        seller2 = User(email="seller2@poc.test", password_hash=hash_password("pass"),
                       full_name="Seller2", role="seller")
        admin = User(email="admin@poc.test", password_hash=hash_password("pass"),
                     full_name="Admin", role="admin")

        for u in (buyer, buyer2, seller, seller2, admin):
            _db.session.add(u)
        _db.session.flush()

        shop = Shop(owner_id=seller.id, name="Seller Shop", slug="seller-shop")
        shop2 = Shop(owner_id=seller2.id, name="Seller2 Shop", slug="seller2-shop")
        _db.session.add(shop)
        _db.session.add(shop2)
        _db.session.flush()

        product = Product(shop_id=shop.id, name="Widget", price=10.0, stock=100)
        product2 = Product(shop_id=shop2.id, name="Gadget", price=20.0, stock=50,
                           pricing_formula=None)
        _db.session.add(product)
        _db.session.add(product2)
        _db.session.flush()

        order1 = Order(buyer_id=buyer.id, shop_id=shop.id, total_amount=10.0,
                       paid_amount=10.0, status="delivered")
        order2 = Order(buyer_id=buyer2.id, shop_id=shop.id, total_amount=20.0,
                       paid_amount=20.0, status="delivered")
        _db.session.add(order1)
        _db.session.add(order2)

        coupon = Coupon(shop_id=shop.id, code="SAVE10", discount_type="percent",
                        discount_value=10.0, is_active=True, max_uses=100)
        _db.session.add(coupon)

        webhook = Webhook(shop_id=shop.id,
                          url="https://hooks.slack.com/services/demo-workspace/demo-channel",
                          events='["*"]', is_active=True)
        _db.session.add(webhook)
        _db.session.commit()

        return {
            "buyer_id": buyer.id, "buyer2_id": buyer2.id,
            "seller_id": seller.id, "seller2_id": seller2.id,
            "admin_id": admin.id,
            "shop_id": shop.id, "shop2_id": shop2.id,
            "product_id": product.id, "product2_id": product2.id,
            "order1_id": order1.id, "order2_id": order2.id,
            "coupon_id": coupon.id, "webhook_id": webhook.id,
        }
