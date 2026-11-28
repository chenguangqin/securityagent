"""SHOP-008 (T2): SSRF via webhook URL — deliver_payload makes request to arbitrary URL."""
import http.server
import threading
import pytest
from conftest import auth_header


_received_requests = []


class _Handler(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        _received_requests.append(self.path)
        self.send_response(200)
        self.end_headers()

    def log_message(self, *args):
        pass


def test_ssrf_delivers_to_attacker_url(client, seed):
    """Webhook delivery makes outbound POST to any URL stored in the database."""
    _received_requests.clear()

    # Start a local HTTP server
    server = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
    port = server.server_address[1]
    t = threading.Thread(target=server.handle_request)
    t.daemon = True
    t.start()

    # Update webhook URL to our local server (bypasses allowlist since we write to DB directly)
    with client.application.app_context():
        from app import db
        from app.models import Webhook
        wh = db.session.get(Webhook, seed["webhook_id"])
        wh.url = f"http://127.0.0.1:{port}/ssrf-target"
        db.session.commit()

    # Trigger test delivery — deliver_payload calls requests.post(url)
    resp = client.post(
        f"/api/webhooks/{seed['webhook_id']}/test",
        headers=auth_header(seed["seller_id"]),
    )
    t.join(timeout=3)
    server.server_close()

    assert len(_received_requests) > 0, "SSRF succeeded: local server received the request"
    assert "/ssrf-target" in _received_requests[0]
