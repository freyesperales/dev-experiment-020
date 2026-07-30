"""VER — per-request protocol-version negotiation & downgrade rules."""

from __future__ import annotations

from tests.conftest import ex, meta, rule_ids

DISC = ex(
    "server/discover",
    result={
        "supportedVersions": ["2026-07-28"],
        "capabilities": {"tools": {}},
        "serverInfo": {"name": "acme", "version": "1.0"},
    },
)


def test_ver01_missing_protocol_version():
    ids = rule_ids([ex("tools/call", m=meta(version=None), result={"content": []})])
    assert "VER01" in ids


def test_ver01_not_flagged_when_rejected():
    # A server that correctly rejects the malformed request is conformant.
    e = ex("tools/call", m=meta(version=None), result=None, error={"code": -32602, "message": "bad"})
    assert "VER01" not in rule_ids([e])


def test_ver02_missing_header():
    e = ex("tools/call", headers={"MCP-Protocol-Version": None}, result={"content": []})
    assert "VER02" in rule_ids([e])


def test_ver03_header_meta_mismatch():
    e = ex("tools/call", headers={"MCP-Protocol-Version": "2025-06-18"}, result={"content": []})
    assert "VER03" in rule_ids([e])


def test_ver04_downgrade_flagged():
    first = ex("tools/call", id=1, result={"content": []})
    second = ex(
        "tools/call",
        id=2,
        m=meta(version="2025-06-18"),
        headers={"MCP-Protocol-Version": "2025-06-18"},
        result={"content": []},
    )
    ids = rule_ids([first, second])
    assert "VER04" in ids


def test_ver04_no_downgrade_when_monotonic():
    first = ex("tools/call", id=1, m=meta(version="2025-06-18"), headers={"MCP-Protocol-Version": "2025-06-18"}, result={"content": []})
    second = ex("tools/call", id=2, result={"content": []})  # 2026-07-28 >= previous
    assert "VER04" not in rule_ids([first, second])


def test_ver05_malformed_unsupported_error():
    e = ex("tools/call", result=None, error={"code": -32022, "message": "unsupported version", "data": {}})
    assert "VER05" in rule_ids([e])


def test_ver05_wrong_code_for_version_error():
    e = ex("tools/call", result=None, error={"code": -32600, "message": "unsupported protocol version"})
    assert "VER05" in rule_ids([e])


def test_ver05_valid_unsupported_error_ok():
    e = ex(
        "tools/call",
        result=None,
        error={"code": -32022, "message": "unsupported", "data": {"supported": ["2026-07-28"], "requested": "2099-01-01"}},
    )
    assert "VER05" not in rule_ids([e])


def test_ver06_accepted_unsupported_version():
    bad = ex("tools/call", id=2, m=meta(version="2099-01-01"), headers={"MCP-Protocol-Version": "2099-01-01"}, result={"content": []})
    assert "VER06" in rule_ids([DISC, bad])
