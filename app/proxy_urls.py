"""Validate proxy configuration without including secret values in errors."""

import json
import re
from collections.abc import Mapping
from urllib.parse import urlsplit


PROXY_SCHEMES = frozenset({"http", "https", "socks5", "socks5h"})


def is_webshare_proxy(candidate):
    if candidate.get("provider") == "webshare" or "webshare" in str(candidate.get("label") or "").lower():
        return True
    try:
        host = urlsplit(candidate.get("url") or "").hostname or ""
        return host == "webshare.io" or host.endswith(".webshare.io")
    except (TypeError, ValueError):
        return False


class ProxyConfigurationError(ValueError):
    """A configured proxy cannot safely be handed to the HTTP transport."""


def validate_proxy_url(value):
    if not isinstance(value, str):
        raise ProxyConfigurationError("Proxy URL must be a string")
    value = value.strip()
    if not value or re.search(r"[\x00-\x20\x7f]|[^\x00-\x7F]", value):
        raise ProxyConfigurationError("Proxy URL contains invalid characters")
    try:
        parsed = urlsplit(value)
        if parsed.scheme not in PROXY_SCHEMES or not parsed.netloc or not parsed.hostname:
            raise ValueError
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError
        if parsed.path not in ("", "/") or parsed.query or parsed.fragment:
            raise ValueError
        if any(char in parsed.hostname for char in ("%", "\\")):
            raise ValueError
    except (TypeError, ValueError):
        raise ProxyConfigurationError(
            "Proxy URL must use http://, https://, socks5:// or socks5h:// with a valid host and port"
        ) from None
    return parsed.scheme + "://" + value.split("://", 1)[1]


def normalize_candidates(candidates, *, strict=True):
    """Unpack (id, URL) pairs explicitly; never confuse a key with a URL."""
    normalized = []
    for candidate in candidates:
        try:
            if isinstance(candidate, Mapping):
                item = dict(candidate)
            elif isinstance(candidate, (tuple, list)) and len(candidate) == 2:
                proxy_id, proxy_url = candidate
                item = {"id": proxy_id, "url": proxy_url}
            else:
                raise ProxyConfigurationError("Proxy candidate must contain an id and URL")
            if "id" not in item or "url" not in item:
                raise ProxyConfigurationError("Proxy candidate is missing its id or URL")
            if not isinstance(item["id"], (str, int)):
                raise ProxyConfigurationError("Proxy candidate id must be a string or integer")
            if item["id"] == "__direct__":
                if item["url"] != "":
                    raise ProxyConfigurationError("Direct routing must not contain a proxy URL")
            else:
                item["url"] = validate_proxy_url(item["url"])
            normalized.append(item)
        except ProxyConfigurationError:
            if strict:
                raise
    return normalized


def validate_custom_proxies(value):
    """Validate the endpoint editor's JSON list before persisting it."""
    try:
        values = json.loads(value) if isinstance(value, str) else value
    except (TypeError, ValueError):
        raise ProxyConfigurationError("Custom proxies must be a JSON list") from None
    if not isinstance(values, list):
        raise ProxyConfigurationError("Custom proxies must be a JSON list")
    return json.dumps([validate_proxy_url(item) for item in values], ensure_ascii=True)
