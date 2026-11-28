"""Webhook subscription endpoints."""

import yaml
from flask import Blueprint, g, jsonify, request

from ..middleware.auth import require_login, require_seller
from ..models import Webhook
from ..repos import shop_repo
from ..services import webhook_service
from .. import db

bp = Blueprint("webhooks", __name__, url_prefix="/api/webhooks")


@bp.route("", methods=["POST"])
@require_seller
def create_webhook():
    data = request.get_json() or {}
    shop_id = data.get("shop_id")
    if not shop_id:
        return jsonify({"error": "shop_id required"}), 400
    shop = shop_repo.get_by_id(shop_id)
    if shop is None or shop.owner_id != g.current_user.id:
        return jsonify({"error": "Access denied"}), 403
    webhook = webhook_service.create_webhook(
        shop_id=shop_id,
        url=data.get("url", ""),
        events=data.get("events", ["*"]),
        secret=data.get("secret"),
    )
    return jsonify({"webhook": webhook.to_dict()}), 201


@bp.route("/<int:webhook_id>/config", methods=["PUT"])
@require_login
def update_webhook_config(webhook_id):
    """Update advanced webhook configuration from a YAML payload.

    Merchants can supply a YAML document with filter rules, retry settings,
    and custom headers.  The raw request body is parsed as YAML.
    """
    webhook = db.session.get(Webhook, webhook_id)
    if webhook is None:
        return jsonify({"error": "Webhook not found"}), 404
    shop = shop_repo.get_by_id(webhook.shop_id)
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    raw_body = request.data.decode("utf-8")
    config = yaml.load(raw_body, Loader=yaml.Loader)
    if not isinstance(config, dict):
        return jsonify({"error": "Invalid YAML config"}), 400
    webhook.config_yaml = raw_body
    if "url" in config:
        webhook.url = config["url"]
    db.session.commit()
    return jsonify({"webhook": webhook.to_dict()}), 200


@bp.route("/<int:webhook_id>/test", methods=["POST"])
@require_login
def trigger_test_webhook(webhook_id):
    """Send a test event to a webhook endpoint."""
    webhook = db.session.get(Webhook, webhook_id)
    if webhook is None:
        return jsonify({"error": "Webhook not found"}), 404
    shop = shop_repo.get_by_id(webhook.shop_id)
    if shop.owner_id != g.current_user.id and g.current_user.role != "admin":
        return jsonify({"error": "Access denied"}), 403
    success = webhook_service.send_notification(
        webhook_id=webhook_id,
        event_type="test",
        payload={"message": "This is a test event"},
    )
    return jsonify({"delivered": success}), 200


@bp.route("/<int:webhook_id>", methods=["DELETE"])
@require_login
def delete_webhook(webhook_id):
    webhook = db.session.get(Webhook, webhook_id)
    if webhook is None:
        return jsonify({"error": "Webhook not found"}), 404
    shop = shop_repo.get_by_id(webhook.shop_id)
    if shop.owner_id != g.current_user.id:
        return jsonify({"error": "Access denied"}), 403
    webhook_service.deactivate(webhook)
    return jsonify({"message": "Webhook deleted"}), 200
