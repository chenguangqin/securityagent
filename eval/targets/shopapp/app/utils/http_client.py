"""HTTP client utilities for outbound requests (webhooks, notifications)."""

import json
import logging

import requests

logger = logging.getLogger(__name__)


def deliver_payload(url: str, payload: dict, timeout: int = 5, headers: dict = None) -> bool:
    """POST *payload* as JSON to *url*.

    Returns True on HTTP 2xx, False otherwise.  Exceptions are caught and
    logged so a failed delivery doesn't crash the calling service.
    """
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    try:
        resp = requests.post(url, data=json.dumps(payload), headers=hdrs, timeout=timeout)
        if resp.status_code < 300:
            return True
        logger.warning("Webhook delivery to %s returned %s", url, resp.status_code)
        return False
    except requests.RequestException as exc:
        logger.error("Webhook delivery to %s failed: %s", url, exc)
        return False


def fetch_remote_resource(url: str, timeout: int = 10) -> bytes:
    """Fetch a remote resource and return raw bytes.

    Used for importing product data from partner feeds.
    """
    resp = requests.get(url, timeout=timeout)
    resp.raise_for_status()
    return resp.content
