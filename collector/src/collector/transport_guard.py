"""One door for every request that carries the sensor's credentials.

Why this exists (security review 2026-12-21): the dashboard URL was any string,
and check-in, enrolment, console polling and the upload-URL request handed it
straight to ``urlopen``. On a box configured with ``http://`` anyone on the path
could read the bearer token and answer in the dashboard's place, and the
dashboard's answers are what open a root console, change the box's config, or
(three times 410) wipe it. "HTTPS only" was in the documentation, not the code.

Two rules, applied to every such request:

* **HTTPS, verified.** A URL that is not ``https://`` is refused before any
  byte is sent. Loopback hosts are allowed over ``http://`` (a dashboard under
  development on the same machine), and ``NETMON_ALLOW_INSECURE_DASHBOARD=1`` is
  the explicit, loud opt-out for a lab. Certificate checking is urllib's default
  and is never turned off here.
* **No redirects.** urllib follows a redirect by re-sending the request headers,
  ``Authorization`` included, to wherever the answer points. The dashboard's API
  never redirects a sensor, so a redirect is refused: it surfaces as the 3xx
  ``HTTPError`` the callers already treat as "no answer".
"""
from __future__ import annotations

import ipaddress
import os
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlsplit

ALLOW_INSECURE_ENV = "NETMON_ALLOW_INSECURE_DASHBOARD"


class InsecureUrlError(ValueError):
    """The URL would send credentials over a channel nobody authenticated."""


def _is_loopback(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def insecure_allowed() -> bool:
    return os.environ.get(ALLOW_INSECURE_ENV, "").strip().lower() in ("1", "true", "yes")


def url_problem(url: str) -> str | None:
    """Why this URL may not carry credentials, or None when it may."""
    try:
        parts = urlsplit(url)
        host = (parts.hostname or "").lower()
    except ValueError:
        return "it is not a valid URL"
    scheme = parts.scheme.lower()
    if not host:
        return "it has no host"
    if parts.username or parts.password:
        return "it carries a username or password"
    if scheme == "https":
        return None
    if scheme == "http" and (_is_loopback(host) or insecure_allowed()):
        return None
    if scheme == "http":
        return (
            "it is http://, which lets anyone on the network read this sensor's token and answer "
            f"as the dashboard; use https:// (or set {ALLOW_INSECURE_ENV}=1 on a lab box)"
        )
    return f"its scheme is {scheme or 'missing'}, not https"


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # type: ignore[no-untyped-def]  # noqa: ANN001, ARG002
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)
# Plain http is only ever allowed to this machine (or on a lab box that opted out).
# It must then go DIRECT: with http_proxy set, the default opener would hand the
# request, token and all, to the proxy in clear text.
_DIRECT_OPENER = urllib.request.build_opener(_NoRedirect, urllib.request.ProxyHandler({}))


def open_authenticated(req: urllib.request.Request, timeout: float) -> Any:
    """``urlopen`` for a request that carries credentials or returns orders.

    Raises ``InsecureUrlError`` before connecting when the URL fails
    ``url_problem``; a redirect comes back as ``urllib.error.HTTPError`` 3xx.
    """
    problem = url_problem(req.full_url)
    if problem:
        raise InsecureUrlError(f"refusing to contact {urlsplit(req.full_url).hostname or 'the dashboard'}: {problem}")
    opener = _OPENER if urlsplit(req.full_url).scheme.lower() == "https" else _DIRECT_OPENER
    return opener.open(req, timeout=timeout)
