# SPDX-License-Identifier: AGPL-3.0-or-later
"""Filter results whose URLs are blocked by a corporate proxy.

This plugin checks result URLs against a corporate HTTP proxy by sending HEAD
requests. When the proxy returns HTTP 403, the result is removed from the
result list. Blocked domains are cached in memory so that repeated searches
do not cause redundant proxy lookups.

Configuration in ``settings.yml``:

.. code:: yaml

   proxy_filter:
     # The proxy URL used to check result URLs (required)
     proxy_url: 'http://corporate-proxy.example.com:8080'
     # Timeout in seconds for each HEAD request (default: 2.0)
     check_timeout: 2.0
     # How long to cache a domain decision in seconds (default: 3600)
     cache_ttl: 3600

   plugins:
     searx.plugins.proxy_filter.SXNGPlugin:
       active: true
"""

import threading
import time
import typing as t

import httpx
from flask_babel import gettext  # pyright: ignore[reportUnknownVariableType]

from searx import settings
from searx.plugins import Plugin, PluginInfo
from searx.plugins._core import log

if t.TYPE_CHECKING:
    import flask
    from searx.search import SearchWithPlugins
    from searx.extended_types import SXNG_Request
    from searx.result_types import Result
    from searx.plugins import PluginCfg


# Domain cache: domain -> (is_blocked: bool, timestamp: float)
_cache: dict[str, tuple[bool, float]] = {}
_cache_lock = threading.Lock()

# Configuration defaults
_proxy_url: str = ""
_check_timeout: float = 2.0
_cache_ttl: float = 3600


def _is_domain_blocked(domain: str) -> bool:
    """Check if a domain is blocked by the corporate proxy.

    Uses a HEAD request through the proxy. Returns True if the proxy
    returns 403, False otherwise. On timeout or network errors, the
    domain is assumed to be allowed (fail-open).
    """
    now = time.monotonic()

    with _cache_lock:
        cached = _cache.get(domain)
        if cached is not None:
            is_blocked, ts = cached
            if now - ts < _cache_ttl:
                return is_blocked

    # Check against proxy with a fresh httpx client (not SearXNG's network
    # stack, because we explicitly need to route through the corporate proxy)
    is_blocked = False
    try:
        with httpx.Client(
            proxy=_proxy_url,
            timeout=_check_timeout,
            verify=False,  # corporate proxies often use custom CAs
        ) as client:
            resp = client.head(f"https://{domain}/", follow_redirects=True)
            if resp.status_code == 403:
                is_blocked = True
    except httpx.TimeoutException:
        log.debug("proxy_filter: timeout checking %s, assuming allowed", domain)
    except httpx.HTTPError as exc:
        log.debug("proxy_filter: error checking %s: %s, assuming allowed", domain, exc)

    with _cache_lock:
        _cache[domain] = (is_blocked, now)

    return is_blocked


class SXNGPlugin(Plugin):
    """Filter results whose URLs are blocked by a corporate HTTP proxy."""

    id = "proxy_filter"

    def __init__(self, plg_cfg: "PluginCfg") -> None:
        super().__init__(plg_cfg)
        self.info = PluginInfo(
            id=self.id,
            name=gettext("Corporate proxy filter"),
            description=gettext(
                "Remove results whose URLs are blocked by a corporate proxy (HTTP 403)."
            ),
            preference_section="privacy",
        )

    def init(self, app: "flask.Flask") -> bool:  # pylint: disable=unused-argument
        global _proxy_url, _check_timeout, _cache_ttl  # pylint: disable=global-statement

        cfg = settings.get(self.id)
        if not cfg or not cfg.get("proxy_url"):
            log.error("proxy_filter: 'proxy_filter.proxy_url' is not configured, disabling plugin")
            return False

        _proxy_url = cfg["proxy_url"]
        _check_timeout = cfg.get("check_timeout", 2.0)
        _cache_ttl = cfg.get("cache_ttl", 3600)

        log.info("proxy_filter: checking results against proxy %s (timeout=%.1fs, ttl=%ds)", _proxy_url, _check_timeout, int(_cache_ttl))
        return True

    def on_result(self, request: "SXNG_Request", search: "SearchWithPlugins", result: "Result") -> bool:
        parsed = getattr(result, "parsed_url", None)
        if not parsed or not parsed.hostname:
            return True

        domain = parsed.hostname
        if _is_domain_blocked(domain):
            self.log.debug("blocked by proxy: %s", result.url)
            return False

        return True
