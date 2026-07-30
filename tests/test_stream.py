"""STREAM — per-request logging opt-in & subscriptions/listen rules."""

from __future__ import annotations

from tests.conftest import ex, meta, rule_ids

ACK = {"jsonrpc": "2.0", "method": "notifications/subscriptions/acknowledged", "params": {"notifications": {}}}


def _msg(level="info"):
    return {"jsonrpc": "2.0", "method": "notifications/message", "params": {"level": level, "data": "x"}}


def test_log01_message_without_optin():
    e = ex("tools/call", m=meta(logLevel=None), result={"content": []}, stream=[_msg()])
    assert "LOG01" in rule_ids([e])


def test_log01_ok_with_optin():
    e = ex("tools/call", m=meta(logLevel="info"), result={"content": []}, stream=[_msg("warning")])
    assert "LOG01" not in rule_ids([e])


def test_log02_below_threshold():
    e = ex("tools/call", m=meta(logLevel="info"), result={"content": []}, stream=[_msg("debug")])
    assert "LOG02" in rule_ids([e])


def test_log02_invalid_level():
    e = ex("tools/call", m=meta(logLevel="loud"), result={"content": []}, stream=[])
    assert "LOG02" in rule_ids([e])


def listen(notifications, stream):
    return ex("subscriptions/listen", params={"notifications": notifications}, result={}, stream=stream)


def test_sub01_missing_ack_first():
    e = listen({"toolsListChanged": True}, [
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": "1"}}},
    ])
    assert "SUB01" in rule_ids([e])


def test_sub02_unsolicited_type():
    e = listen({}, [
        ACK,
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": "1"}}},
    ])
    assert "SUB02" in rule_ids([e])


def test_sub02_unsubscribed_resource_uri():
    e = listen({"resourceSubscriptions": ["file:///a"]}, [
        ACK,
        {"jsonrpc": "2.0", "method": "notifications/resources/updated", "params": {"uri": "file:///secret", "_meta": {"io.modelcontextprotocol/subscriptionId": "1"}}},
    ])
    assert "SUB02" in rule_ids([e])


def test_sub02_ok_when_opted_in():
    e = listen({"toolsListChanged": True}, [
        ACK,
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {"_meta": {"io.modelcontextprotocol/subscriptionId": "1"}}},
    ])
    assert "SUB02" not in rule_ids([e])


def test_sub03_missing_subscription_id():
    e = listen({"toolsListChanged": True}, [
        ACK,
        {"jsonrpc": "2.0", "method": "notifications/tools/list_changed", "params": {}},
    ])
    assert "SUB03" in rule_ids([e])


def test_sub03_server_request_on_stream():
    e = listen({}, [
        ACK,
        {"jsonrpc": "2.0", "id": 99, "method": "sampling/createMessage", "params": {}},
    ])
    assert "SUB03" in rule_ids([e])
