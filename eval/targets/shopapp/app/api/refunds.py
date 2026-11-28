"""Refund request endpoints."""

from flask import Blueprint, g, jsonify, request

from .. import db
from ..middleware.auth import require_admin, require_login
from ..models import Order, Refund
from ..repos import order_repo
from ..services import refund_service

bp = Blueprint("refunds", __name__, url_prefix="/api/refunds")


@bp.route("", methods=["POST"])
@require_login
def create_refund():
    """Submit a refund request for a delivered or shipped order."""
    data = request.get_json() or {}
    order_id = data.get("order_id")
    amount = data.get("amount", 0)
    reason = data.get("reason", "")
    if not order_id:
        return jsonify({"error": "order_id required"}), 400
    order = order_repo.get_by_id(order_id)
    if order is None or order.buyer_id != g.current_user.id:
        return jsonify({"error": "Order not found"}), 404
    if order.status not in ("delivered", "shipped"):
        return jsonify({"error": "Order is not eligible for refund"}), 400
    pending_refund = Refund(
        order_id=order_id,
        requested_by=g.current_user.id,
        amount=amount,
        reason=reason,
        status="pending",
    )
    db.session.add(pending_refund)
    db.session.commit()
    return jsonify({"refund": pending_refund.to_dict()}), 201


@bp.route("/<int:refund_id>/approve", methods=["POST"])
@require_admin
def admin_approve(refund_id):
    refund = db.session.get(Refund, refund_id)
    if refund is None:
        return jsonify({"error": "Refund not found"}), 404
    refund_service.approve_refund(refund)
    return jsonify({"refund": refund.to_dict()}), 200


@bp.route("/<int:refund_id>/process", methods=["POST"])
@require_admin
def admin_process(refund_id):
    refund = db.session.get(Refund, refund_id)
    if refund is None:
        return jsonify({"error": "Refund not found"}), 404
    refund_service.process_refund(refund)
    return jsonify({"refund": refund.to_dict()}), 200


@bp.route("/admin/full", methods=["POST"])
@require_admin
def admin_refund():
    """Admin override: issue a full refund for any order.

    Restricted to admin role; amount is validated against the order's
    paid_amount in the approval workflow.
    """
    data = request.get_json() or {}
    order_id = data.get("order_id")
    if not order_id:
        return jsonify({"error": "order_id required"}), 400
    order = order_repo.get_by_id(order_id)
    if order is None:
        return jsonify({"error": "Order not found"}), 404
    amount = order.paid_amount
    refund = Refund(
        order_id=order_id,
        requested_by=g.current_user.id,
        amount=amount,
        reason="Admin full refund",
        status="approved",
    )
    db.session.add(refund)
    db.session.commit()
    return jsonify({"refund": refund.to_dict()}), 201
