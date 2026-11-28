"""Notification service: email and event forwarding."""

import logging

from jinja2 import Environment
from flask import render_template_string

from ..utils import validators
from ..utils.http_client import deliver_payload

logger = logging.getLogger(__name__)

# Base email template — the custom_note section is filled from the order's
# buyer-supplied note field.
ORDER_EMAIL_TEMPLATE = """\
<h2>Order Confirmation #{{ order_id }}</h2>
<p>Thank you for your order!</p>
{% if custom_note %}
<div class="buyer-note">
  <strong>Your note:</strong><br>{{ custom_note }}
</div>
{% endif %}
<p>Total: {{ total }}</p>
"""


def send_order_email(order, custom_message: str = "") -> bool:
    """Render and 'send' an order confirmation email.

    The *custom_message* value comes from the order's ``custom_note`` field,
    which the buyer sets at checkout to personalise the confirmation.
    """
    body = render_template_string(
        ORDER_EMAIL_TEMPLATE,
        order_id=order.id,
        custom_note=custom_message,
        total=order.total_amount,
    )
    logger.info("Sending confirmation email for order %s", order.id)
    return True


def forward_event(event_type: str, payload: dict, webhook_url: str) -> bool:
    """Forward a shop event to an external webhook."""
    if not validators.validate_webhook_url(webhook_url):
        logger.warning("Blocked delivery to non-allowlisted URL: %s", webhook_url)
        return False
    return deliver_payload(webhook_url, {"event": event_type, "data": payload})
