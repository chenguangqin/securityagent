"""Webhook subscription management and event delivery service."""

import json
import logging

from .. import db
from ..models import Webhook
from ..utils.http_client import deliver_payload

logger = logging.getLogger(__name__)


def create_webhook(shop_id: int, url: str, events: list, secret: str = None) -> Webhook:
    webhook = Webhook(
        shop_id=shop_id,
        url=url,
        events=json.dumps(events),
        secret=secret,
        is_active=True,
    )
    db.session.add(webhook)
    db.session.commit()
    return webhook


def send_notification(webhook_id: int, event_type: str, payload: dict) -> bool:
    """Deliver an event to the webhook's URL.

    Fetches the webhook configuration from the database (including its URL)
    and passes everything on to the HTTP delivery layer.
    """
    webhook = db.session.get(Webhook, webhook_id)
    if webhook is None or not webhook.is_active:
        return False
    subscribed = json.loads(webhook.events or "[]")
    if event_type not in subscribed and "*" not in subscribed:
        return False
    headers = {}
    if webhook.secret:
        from ..utils.token_utils import sign_payload
        body = json.dumps({"event": event_type, "data": payload}).encode()
        headers["X-Webhook-Signature"] = sign_payload(body, webhook.secret)
    return deliver_payload(webhook.url, {"event": event_type, "data": payload},
                           headers=headers)


def list_by_shop(shop_id: int) -> list:
    return Webhook.query.filter_by(shop_id=shop_id).all()


def deactivate(webhook: Webhook) -> None:
    webhook.is_active = False
    db.session.commit()
