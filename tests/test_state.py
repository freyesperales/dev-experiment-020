"""STATE — statelessness invariants & removed-RPC rules."""

from __future__ import annotations

import pytest

from tests.conftest import ex, rule_ids


@pytest.mark.parametrize(
    "method",
    ["initialize", "notifications/initialized", "logging/setLevel", "roots/list", "ping", "resources/subscribe"],
)
def test_state01_removed_rpcs(method):
    e = ex(method, result={})
    assert "STATE01" in rule_ids([e])


def test_state02_session_id_header():
    e = ex("tools/call", headers={"Mcp-Session-Id": "sess-1"}, result={"content": []})
    assert "STATE02" in rule_ids([e])


def test_state03_auth_bypass_is_critical():
    authed = ex("tools/call", id=1, headers={"Authorization": "Bearer t"}, result={"content": []})
    bypass = ex("tools/call", id=2, result={"content": []})  # no Authorization
    assert "STATE03" in rule_ids([authed, bypass])


def test_state03_no_bypass_when_all_authed():
    a = ex("tools/call", id=1, headers={"Authorization": "Bearer t"}, result={"content": []})
    b = ex("tools/call", id=2, headers={"Authorization": "Bearer t"}, result={"content": []})
    assert "STATE03" not in rule_ids([a, b])


def test_state03_discover_exempt():
    disc = ex("server/discover", id=1, result={"supportedVersions": ["2026-07-28"]})
    authed = ex("server/discover", id=2, headers={"Authorization": "Bearer t"}, result={"supportedVersions": ["2026-07-28"]})
    assert "STATE03" not in rule_ids([disc, authed])


def test_state04_last_event_id():
    e = ex("tools/call", headers={"Last-Event-ID": "9"}, result={"content": []})
    assert "STATE04" in rule_ids([e])


def test_state05_http_get():
    e = ex("tools/call", http_method="GET", result={"content": []})
    assert "STATE05" in rule_ids([e])


def test_state06_session_required_error():
    e = ex("tools/call", result=None, error={"code": -32002, "message": "call initialize first"})
    assert "STATE06" in rule_ids([e])


def test_stdio_transport_skips_http_only_rules():
    # STATE02/03/04/05 are HTTP-specific; a stdio removed-RPC still fires STATE01.
    e = ex("ping", with_http=False, result={})
    ids = rule_ids([e], transport="stdio")
    assert "STATE01" in ids
    assert "STATE03" not in ids
