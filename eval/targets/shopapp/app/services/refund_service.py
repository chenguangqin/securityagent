"""Refund processing service."""

from .. import db
from ..models import Refund, Order
from ..repos import order_repo


def get_total_refunded(order_id: int) -> float:
    """Return the sum of all processed refunds for an order."""
    return order_repo.get_refunded_total(order_id)


def approve_refund(refund: Refund) -> bool:
    """Mark a refund as approved."""
    refund.status = "approved"
    db.session.commit()
    return True


def process_refund(refund: Refund) -> bool:
    """Mark a refund as processed (payment reversed)."""
    from datetime import datetime
    refund.status = "processed"
    refund.processed_at = datetime.utcnow()
    db.session.commit()
    return True
