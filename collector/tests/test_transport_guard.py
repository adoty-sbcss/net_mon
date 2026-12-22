"""Requests that carry the sensor's credentials go over verified HTTPS, never follow
a redirect, and a refusal never looks like an answer from the dashboard."""
from __future__ import annotations

import http.server
import json
import threading
import urllib.error
import urllib.request

import pytest

from collector import blob_upload, checkin
from collector import transport_guard as tg


@pytest.mark.parametrize("url", [
    "https://netmon.example.org/api/sensor/checkin",
    "https://10.1.2.3:8443/x",
    "http://localhost:3000/api/sensor/checkin",
    "http://127.0.0.1:3000/x",
    "http://[::1]:3000/x",
    "http://dev.localhost/x",
])
def test_urls_that_may_carry_credentials(url, monkeypatch):
    monkeypatch.delenv(tg.ALLOW_INSECURE_ENV, raising=False)
    assert tg.url_problem(url) is None


@pytest.mark.parametrize("url", [
    "http://netmon.example.org/api/sensor/checkin",
    "http://10.1.2.3/x",
    "http://localhost.example.org/x",          # not loopback: only looks like it
    "http://127.0.0.1.example.org/x",
    "ftp://netmon.example.org/x",
    "file:///etc/passwd",
    "netmon.example.org/api",                  # no scheme
    "https://user:pw@netmon.example.org/x",
    "https:///x",
    "",
])
def test_urls_that_may_not(url, monkeypatch):
    monkeypatch.delenv(tg.ALLOW_INSECURE_ENV, raising=False)
    assert tg.url_problem(url) is not None


def test_the_lab_opt_out_is_explicit(monkeypatch):
    monkeypatch.setenv(tg.ALLOW_INSECURE_ENV, "1")
    assert tg.url_problem("http://10.1.2.3/x") is None
    assert tg.url_problem("ftp://10.1.2.3/x") is not None       # the opt-out is for http only
    monkeypatch.setenv(tg.ALLOW_INSECURE_ENV, "0")
    assert tg.url_problem("http://10.1.2.3/x") is not None


class _Server:
    """A loopback http server that records what reached it."""

    def __init__(self, handler):
        self.hits: list[tuple[str, str | None]] = []
        outer = self

        class H(http.server.BaseHTTPRequestHandler):
            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                self.rfile.read(n)
                outer.hits.append((self.path, self.headers.get("Authorization")))
                handler(self)

            do_GET = do_POST  # noqa: N815

            def log_message(self, *a):  # noqa: ANN002
                pass

        self.httpd = http.server.HTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        threading.Thread(target=self.httpd.serve_forever, daemon=True).start()

    def close(self):
        self.httpd.shutdown()
        self.httpd.server_close()


def _json(h, code, body):
    raw = json.dumps(body).encode()
    h.send_response(code)
    h.send_header("Content-Type", "application/json")
    h.send_header("Content-Length", str(len(raw)))
    h.end_headers()
    h.wfile.write(raw)


def test_a_plain_http_dashboard_is_never_contacted(monkeypatch):
    """Positive control first: the same call reaches a loopback server. Then the
    opener is replaced with one that fails the test if anything is sent."""
    monkeypatch.delenv(tg.ALLOW_INSECURE_ENV, raising=False)
    srv = _Server(lambda h: _json(h, 200, {"ok": True}))
    try:
        payload, status = checkin._post_status(f"{srv.url}/api/sensor/checkin", "nms1_tok", {})
        assert (payload, status) == ({"ok": True}, 200) and srv.hits[0][1] == "Bearer nms1_tok"
    finally:
        srv.close()

    class Boom:
        def open(self, *a, **k):  # noqa: ANN002, ANN003
            raise AssertionError("a request was sent to a plain-http dashboard")

    monkeypatch.setattr(tg, "_OPENER", Boom())
    payload, status = checkin._post_status("http://netmon.example.org/api/sensor/checkin", "nms1_tok", {})
    # Not an HTTP status: a 401 would make the box drop its token, a 410 counts toward a wipe.
    assert payload is None and status is None
    with pytest.raises(tg.InsecureUrlError):
        blob_upload._post_json("http://netmon.example.org/api/sensor/bundle-upload-url", "nms1_tok", {})


# 301/302/303 are the ones that matter: plain urllib re-sends a POST there as a GET
# with the Authorization header kept. (It already refuses a POST on 307/308.)
@pytest.mark.parametrize("code", [301, 302, 303, 307, 308])
def test_a_redirect_is_not_followed_and_the_token_goes_nowhere_else(monkeypatch, code):
    monkeypatch.delenv(tg.ALLOW_INSECURE_ENV, raising=False)
    elsewhere = _Server(lambda h: _json(h, 200, {"commands": [{"command": "open-console"}]}))

    def redirect(h):
        h.send_response(code)
        h.send_header("Location", f"{elsewhere.url}/api/sensor/checkin")
        h.send_header("Content-Length", "0")
        h.end_headers()

    front = _Server(redirect)
    try:
        payload, status = checkin._post_status(f"{front.url}/api/sensor/checkin", "nms1_tok", {})
        assert payload is None and status == code
        assert len(front.hits) == 1 and elsewhere.hits == []
        with pytest.raises(urllib.error.HTTPError):
            blob_upload._post_json(f"{front.url}/api/sensor/bundle-upload-url", "nms1_tok", {})
        assert elsewhere.hits == []
    finally:
        front.close()
        elsewhere.close()


def test_every_credentialed_request_uses_the_guard():
    """No direct urlopen in the two modules that talk to the dashboard: a new call
    added beside the old ones would skip both rules without failing anything else."""
    import inspect

    for mod in (checkin, blob_upload):
        src = inspect.getsource(mod)
        assert "urlopen(" not in src, f"{mod.__name__} calls urlopen directly; use transport_guard.open_authenticated"
        assert "open_authenticated(" in src


def test_loopback_http_never_goes_through_a_proxy(monkeypatch):
    """With http_proxy set, the default opener would send the token to the proxy."""
    monkeypatch.delenv(tg.ALLOW_INSECURE_ENV, raising=False)
    proxy = _Server(lambda h: _json(h, 200, {"via": "proxy"}))
    real = _Server(lambda h: _json(h, 200, {"via": "direct"}))
    for k in ("no_proxy", "NO_PROXY"):
        monkeypatch.delenv(k, raising=False)
    for k in ("http_proxy", "HTTP_PROXY"):
        monkeypatch.setenv(k, proxy.url)
    # An opener reads the proxy environment when it is BUILT. Rebuild the ordinary
    # one now so it really would use the proxy; otherwise this test passes on
    # nothing (it did, against the code before the direct opener existed).
    proxied = urllib.request.build_opener(tg._NoRedirect)
    monkeypatch.setattr(tg, "_OPENER", proxied)
    try:
        # Positive control: the ordinary opener DOES send loopback http to the proxy.
        req = urllib.request.Request(f"{real.url}/control", data=b"{}", method="POST")
        with proxied.open(req, timeout=5) as resp:
            assert json.loads(resp.read()) == {"via": "proxy"}
        assert len(proxy.hits) == 1 and real.hits == []
        proxy.hits.clear()
        payload, status = checkin._post_status(f"{real.url}/api/sensor/checkin", "nms1_tok", {})
        assert status == 200 and payload == {"via": "direct"}
        assert proxy.hits == [] and len(real.hits) == 1
    finally:
        proxy.close()
        real.close()
