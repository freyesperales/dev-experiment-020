"""Capture-model parsing and accessor tests."""

from __future__ import annotations

import pytest

from passport.models import CaptureError, Exchange, load_capture, parse_capture
from tests.conftest import ex, meta


def test_load_missing_file_raises():
    with pytest.raises(CaptureError, match="not found"):
        load_capture("does-not-exist-xyz.json")


def test_bad_json_raises(tmp_path):
    p = tmp_path / "bad.json"
    p.write_text("{not json", encoding="utf-8")
    with pytest.raises(CaptureError, match="not valid JSON"):
        load_capture(p)


def test_non_object_top_level():
    with pytest.raises(CaptureError, match="must be a JSON object"):
        parse_capture([1, 2, 3])


def test_unknown_transport():
    with pytest.raises(CaptureError, match="transport"):
        parse_capture({"transport": "carrier-pigeon", "exchanges": []})


def test_exchange_missing_request():
    with pytest.raises(CaptureError, match="missing object 'request'"):
        parse_capture({"exchanges": [{"response": {}}]})


def test_stream_must_be_list():
    bad = {"exchanges": [{"request": {}, "response": {}, "stream": {}}]}
    with pytest.raises(CaptureError, match="'stream' must be a list"):
        parse_capture(bad)


def test_header_lookup_is_case_insensitive():
    e = Exchange(0, "e0", {"headers": {"MCP-Protocol-Version": "2026-07-28"}}, {}, {}, [])
    assert e.header("mcp-protocol-version") == "2026-07-28"
    assert e.header("Absent") is None


def test_is_success_true_only_with_result():
    ok = parse_capture({"exchanges": [ex("tools/call", result={"content": []})]}).exchanges[0]
    assert ok.is_success is True
    err = parse_capture(
        {"exchanges": [ex("tools/call", result=None, error={"code": -32602, "message": "x"})]}
    ).exchanges[0]
    assert err.is_success is False


def test_client_capabilities_absent_vs_empty():
    absent = parse_capture({"exchanges": [ex("tools/call", m=meta(caps=None))]}).exchanges[0]
    empty = parse_capture({"exchanges": [ex("tools/call", m=meta(caps={}))]}).exchanges[0]
    assert absent.client_capabilities is None
    assert empty.client_capabilities == {}


def test_notification_has_no_id():
    e = parse_capture({"exchanges": [ex("notifications/cancelled", id=None)]}).exchanges[0]
    assert e.is_notification is True


def test_input_requests_extracted():
    e = parse_capture(
        {"exchanges": [ex("tools/call", result={"inputRequests": [{"method": "sampling/createMessage"}]})]}
    ).exchanges[0]
    assert e.input_requests()[0]["method"] == "sampling/createMessage"


def test_discover_accessor():
    c = parse_capture({"exchanges": [ex("server/discover", result={"supportedVersions": ["2026-07-28"]})]})
    assert c.discover is not None
    assert c.discover.method == "server/discover"
