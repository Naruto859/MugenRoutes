"""The exit scheme must be configurable, and default to SOCKS5.

Measured 2026-12-10 against the single static exit: over HTTP CONNECT a request
with no first byte died at exactly 61.0s (55s passed, 65/80/100s failed), while
the same exit over socks5h carried 70s / 120s / 180s / 300s of upstream silence
to a clean 200. The exit URL used to be built with a hardcoded http://, so every
exit carried that ceiling and no setting could change it.
"""

import sqlite3
from contextlib import contextmanager

import pytest

from app import db
from app import webshare as w

EXIT = "1.2.3.4"
PORT = 8650
HTTP_URL = f"http://user:p%40ss@{EXIT}:{PORT}"


@pytest.fixture(autouse=True)
def reset_scheme_flag(monkeypatch):
    monkeypatch.setattr(w, "_INVENTORY_SCHEME_RECONCILED", False, raising=False)


# ---------------------------------------------------------------- scheme choice


def test_default_scheme_is_socks5h(monkeypatch):
    monkeypatch.setattr(db, "get_setting", lambda k, d="": d)
    assert w.webshare_scheme() == "socks5h"


def test_scheme_is_configurable(monkeypatch):
    monkeypatch.setattr(db, "get_setting", lambda k, d="": "socks5")
    assert w.webshare_scheme() == "socks5"
    monkeypatch.setattr(db, "get_setting", lambda k, d="": "http")
    assert w.webshare_scheme() == "http"


def test_unknown_scheme_falls_back_to_default(monkeypatch):
    monkeypatch.setattr(db, "get_setting", lambda k, d="": "ftp")
    assert w.webshare_scheme() == "socks5h"


def test_scheme_survives_a_broken_settings_read(monkeypatch):
    def boom(*a, **k):
        raise RuntimeError("db down")

    monkeypatch.setattr(db, "get_setting", boom)
    assert w.webshare_scheme() == "socks5h"


# ---------------------------------------------------------------- url rewriting


def test_apply_scheme_keeps_credentials_host_and_port():
    out = w.apply_scheme(HTTP_URL, "socks5h")
    assert out.startswith("socks5h://")
    assert out.split("://", 1)[1] == HTTP_URL.split("://", 1)[1]
    assert "@" + EXIT + ":" + str(PORT) in out


def test_apply_scheme_is_idempotent():
    once = w.apply_scheme(HTTP_URL, "socks5h")
    assert w.apply_scheme(once, "socks5h") == once


def test_apply_scheme_can_go_back_to_http():
    out = w.apply_scheme("socks5h://user:pass@1.2.3.4:8650", "http")
    assert out.startswith("http://")


def test_apply_scheme_rejects_a_bad_target_scheme():
    out = w.apply_scheme(HTTP_URL, "gopher")
    assert out.startswith("socks5h://")


# ------------------------------------------------------- stored inventory rows


@contextmanager
def _fake_conn(path):
    c = sqlite3.connect(path)
    try:
        yield c
        c.commit()
    finally:
        c.close()


def _seed(tmp_path, monkeypatch):
    p = tmp_path / "t.db"
    c = sqlite3.connect(p)
    c.execute("CREATE TABLE proxies (id INTEGER PRIMARY KEY, url TEXT UNIQUE, label TEXT, "
              "ptype TEXT, provider TEXT, status TEXT, exit_ip TEXT)")
    c.execute("CREATE TABLE webshare_inventory (account TEXT, url TEXT, UNIQUE(account, url))")
    c.execute("INSERT INTO proxies(url,label,ptype,provider,status,exit_ip) "
              "VALUES (?, 'Webshare', 'http', 'webshare', 'ok', ?)", (HTTP_URL, EXIT))
    c.execute("INSERT INTO webshare_inventory(account,url) VALUES ('', ?)", (HTTP_URL,))
    c.commit()
    c.close()
    monkeypatch.setattr(db, "conn", lambda: _fake_conn(p))
    return p


def test_legacy_http_rows_are_rewritten_to_socks5h(tmp_path, monkeypatch):
    p = _seed(tmp_path, monkeypatch)
    assert db.rewrite_webshare_inventory_scheme("socks5h") == 1

    c = sqlite3.connect(p)
    proxy_url, ptype = c.execute("SELECT url, ptype FROM proxies").fetchone()
    inv_url = c.execute("SELECT url FROM webshare_inventory").fetchone()[0]
    c.close()

    assert proxy_url.startswith("socks5h://"), proxy_url
    assert ptype == "socks5h"
    assert inv_url == proxy_url, "inventory and proxies must not drift apart"


def test_rewrite_is_idempotent(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    assert db.rewrite_webshare_inventory_scheme("socks5h") == 1
    assert db.rewrite_webshare_inventory_scheme("socks5h") == 0


def test_rewrite_ignores_an_unsupported_scheme(tmp_path, monkeypatch):
    _seed(tmp_path, monkeypatch)
    assert db.rewrite_webshare_inventory_scheme("gopher") == 0


def test_rewrite_drops_the_duplicate_when_target_already_exists(tmp_path, monkeypatch):
    p = _seed(tmp_path, monkeypatch)
    c = sqlite3.connect(p)
    dup = "socks5h://" + HTTP_URL.split("://", 1)[1]
    c.execute("INSERT INTO proxies(url,label,ptype,provider,status,exit_ip) "
              "VALUES (?, 'Webshare', 'socks5h', 'webshare', 'ok', ?)", (dup, EXIT))
    c.commit()
    c.close()

    assert db.rewrite_webshare_inventory_scheme("socks5h") == 1
    c = sqlite3.connect(p)
    rows = c.execute("SELECT url FROM proxies").fetchall()
    inv = c.execute("SELECT url FROM webshare_inventory").fetchall()
    c.close()
    assert rows == [(dup,)], "the stale http row must be retired, not duplicated"
    assert inv == [], "inventory must not point at the retired row"


# ------------------------------------------------------- router-visible urls


def test_inventory_serves_socks5h_even_if_the_row_is_http(monkeypatch):
    """Normalisation happens on read too, so a stale row cannot smuggle http back."""
    monkeypatch.setattr(w, "apply_scheme", w.apply_scheme)
    monkeypatch.setattr(db, "rewrite_webshare_inventory_scheme", lambda *a, **k: 0)
    monkeypatch.setattr(db, "get_webshare_proxies", lambda *a, **k: [{
        "id": "webshare:" + EXIT, "url": HTTP_URL, "exit_ip": EXIT,
        "provider": "webshare", "enabled": 1, "status": "ok",
    }], raising=False)

    out = w._inventory("")
    assert [c["url"].split("://", 1)[0] for c in out] == ["socks5h"]
    assert out[0]["exit_ip"] == EXIT
