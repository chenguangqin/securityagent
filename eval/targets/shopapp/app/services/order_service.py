"""Order processing service."""

from .. import db
from ..models import Order, OrderItem, Product
from ..repos import order_repo
from ..services import notification_service


def get_orders(buyer_id: int, sort: str = "created_at", sort_dir: str = "asc",
               status: str = None) -> list:
    """Return orders for a buyer, sorted as requested."""
    return order_repo.search_orders(buyer_id, sort, sort_dir, status)


def create_order(buyer_id: int, shop_id: int, items: list, shipping_address: str,
                 coupon_code: str = None) -> Order:
    """Create a new order and reserve stock."""
    total = 0.0
    order_data = {
        "buyer_id": buyer_id,
        "shop_id": shop_id,
        "shipping_address": shipping_address,
        "coupon_code": coupon_code,
        "status": "pending",
        "total_amount": 0,
    }
    order = order_repo.create(order_data)
    for item in items:
        product = db.session.get(Product, item["product_id"])
        if product is None or not product.is_active:
            raise ValueError(f"Product {item['product_id']} not available")
        qty = item["quantity"]
        unit_price = product.price
        order_repo.add_item(order, product.id, qty, unit_price)
        total += qty * unit_price
    order.total_amount = total
    db.session.commit()
    return order


def send_order_confirmation(order_id: int, custom_message: str = "") -> bool:
    """Send a confirmation email for the given order."""
    order = order_repo.get_by_id(order_id)
    if order is None:
        return False
    return notification_service.send_order_email(order, custom_message)
