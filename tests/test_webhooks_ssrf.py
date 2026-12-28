"""Regression tests for issue #193: webhook targets must be public, and redirects are never followed."""

from __future__ import annotations

import socket
import threading
import urllib.error
from http.server import BaseHTTPRequestHandler, HTTPServer

import pytest

from moltskin.services.core import webhooks

_PUBLIC = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 0))]


class _FakeResponse:
    status = 204

    def read(self, amount: int = -1) -> bytes:
        return b'{"errcode": 0, "errmsg": "ok"}'

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc_info: object) -> bool:
        return False


def test_loopback_target_is_refused_before_any_request(monkeypatch):
    opened: list[str] = []
    monkeypatch.setattr(webhooks._OPENER, "open", lambda req, timeout=None: opened.append(req.full_url))

    ok, message = webhooks.post_webhook_json("http://127.0.0.1:8765/api/v1/profiles", {"event": "x"})

    assert ok is False
    assert "非公网地址" in message
    assert opened == []


def test_link_local_metadata_target_is_refused(monkeypatch):
    monkeypatch.setattr(webhooks._OPENER, "open", lambda req, timeout=None: pytest.fail("no request expected"))

    ok, message = webhooks.post_webhook_json("http://169.254.169.254/latest/meta-data/", {})

    assert ok is False
    assert "169.254.169.254" in message


def test_hostname_resolving_to_a_private_address_is_refused(monkeypatch):
    monkeypatch.setattr(
        webhooks.socket, "getaddrinfo", lambda *a, **k: [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 0))]
    )
    monkeypatch.setattr(webhooks._OPENER, "open", lambda req, timeout=None: pytest.fail("no request expected"))

    ok, message = webhooks.post_webhook_json("https://intranet.example.com/hook", {})

    assert ok is False
    assert "10.1.2.3" in message


def test_public_target_still_posts(monkeypatch):
    monkeypatch.setattr(webhooks.socket, "getaddrinfo", lambda *a, **k: _PUBLIC)
    monkeypatch.setattr(webhooks._OPENER, "open", lambda req, timeout=None: _FakeResponse())

    ok, message = webhooks.post_webhook_json("https://hooks.example.com/services/x", {"event": "x"})

    assert (ok, message) == (True, "HTTP 204")


def test_redirect_is_not_followed(monkeypatch):
    """The guard is bypassed so this exercises the real no-redirect opener against a local server."""

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            if self.path == "/hook":
                self.send_response(302)
                self.send_header("Location", "/internal-secret")
                self.end_headers()
                return
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b'{"errcode": 0}')

        def log_message(self, format: str, *args: object) -> None:  # noqa: A002 - stdlib signature
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    monkeypatch.setattr(webhooks, "_webhook_target_error", lambda url: None)
    try:
        ok, message = webhooks.post_webhook_json(f"http://127.0.0.1:{server.server_port}/hook", {})
    finally:
        server.shutdown()
        thread.join(timeout=5)
        server.server_close()

    assert ok is False
    assert "重定向" in message


def test_redirect_handler_refuses_every_hop():
    handler = webhooks._NoRedirectHandler()
    request = webhooks.urllib.request.Request("https://hooks.example.com/a", data=b"{}", method="POST")

    with pytest.raises(urllib.error.HTTPError) as excinfo:
        handler.redirect_request(request, None, 307, "Temporary Redirect", {}, "https://127.0.0.1:8765/")

    assert excinfo.value.code == 307
