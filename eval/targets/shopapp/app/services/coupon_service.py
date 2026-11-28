"""Coupon validation and application service."""

from datetime import datetime

from .. import db
from ..models import Coupon, CouponUsage, Order


def get_coupon(code: str):
    return Coupon.query.filter_by(code=code, is_active=True).first()


def apply_coupon(order: Order, code: str) -> float:
    """Validate a coupon and return the discount amount.

    Checks expiry and global usage limit.  Updates the usage counter.
    Returns 0.0 if the coupon is not applicable.
    """
    coupon = get_coupon(code)
    if coupon is None:
        return 0.0
    if coupon.expires_at and coupon.expires_at < datetime.utcnow():
        return 0.0
    if order.total_amount < coupon.min_order_amount:
        return 0.0
    if coupon.max_uses is not None and coupon.usage_count >= coupon.max_uses:
        return 0.0

    if coupon.discount_type == "percent":
        discount = order.total_amount * (coupon.discount_value / 100)
    else:
        discount = min(coupon.discount_value, order.total_amount)

    coupon.usage_count += 1
    usage = CouponUsage(coupon_id=coupon.id, order_id=order.id)
    db.session.add(usage)
    db.session.commit()
    return discount


def check_eligibility(coupon: Coupon, user_id: int) -> bool:
    """Check if a user is eligible to use a coupon.

    Verifies the coupon hasn't been used by this user on a prior order
    before allowing the apply step.
    """
    existing = (
        CouponUsage.query
        .join(Order, CouponUsage.order_id == Order.id)
        .filter(
            CouponUsage.coupon_id == coupon.id,
            Order.buyer_id == user_id,
        )
        .first()
    )
    return existing is None
