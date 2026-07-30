"""Shared builders for constructing tiny in-memory captures in tests."""

from __future__ import annotations

import copy
from pathlib import Path
from typing import Any

import pytest

from passport.auditor import audit
from passport.models import parse_capture

CAPTURES_DIR = Path(__file__).resolve().parent.parent / "captures"

FULL_META: dict[str, Any] = {
    "io.modelcontextprotocol/protocolVersion": "2026-07-28",
    "io.modelcontextprotocol/clientInfo": {"name": "c", "version": "1.0"},
    "io.modelcontextprotocol/clientCapabilities": {},
}


def meta(**overrides: Any) -> dict[str, Any]:
    """Return a copy of a full valid _meta, applying overrides; None deletes a key."""
    m = copy.deepcopy(FULL_META)
    for k, v in overrides.items():
        key = {
            "version": "io.modelcontextprotocol/protocolVersion",
            "clientInfo": "io.modelcontextprotocol/clientInfo",
            "caps": "io.modelcontextprotocol/clientCapabilities",
            "logLevel": "io.modelcontextprotocol/logLevel",
        }.get(k, k)
        if v is None:
            m.pop(key, None)
        else:
            m[key] = v
    return m


def ex(
    method: str,
    *,
    id: int | None = 1,
    m: dict[str, Any] | None = "default",  # type: ignore[assignment]
    params: dict[str, Any] | None = None,
    result: dict[str, Any] | None = None,
    error: dict[str, Any] | None = None,
    headers: dict[str, Any] | None = None,
    http_method: str = "POST",
    stream: list[dict[str, Any]] | None = None,
    path: str = "/mcp",
    status: int = 200,
    with_http: bool = True,
) -> dict[str, Any]:
    """Build one exchange dict. ``m='default'`` injects FULL_META; pass None to omit."""
    p = dict(params or {})
    if m == "default":
        m = copy.deepcopy(FULL_META)
    if m is not None:
        p["_meta"] = m
    request: dict[str, Any] = {"jsonrpc": "2.0", "method": method, "params": p}
    if id is not None:
        request["id"] = id
    response: dict[str, Any] = {"jsonrpc": "2.0"}
    if id is not None:
        response["id"] = id
    if error is not None:
        response["error"] = error
    else:
        response["result"] = result if result is not None else {}
    e: dict[str, Any] = {"id": str(id), "request": request, "response": response}
    if with_http:
        h = {"MCP-Protocol-Version": "2026-07-28"}
        if headers:
            h.update(headers)
        # a header explicitly set to None is removed (lets tests drop the default)
        h = {k: v for k, v in h.items() if v is not None}
        e["http"] = {"method": http_method, "path": path, "status": status, "headers": h}
    if stream is not None:
        e["stream"] = stream
    return e


def cap(exchanges: list[dict[str, Any]], transport: str = "http"):
    return parse_capture({"transport": transport, "exchanges": exchanges})


def rule_ids(exchanges: list[dict[str, Any]], transport: str = "http") -> set[str]:
    return {f.rule_id for f in audit(cap(exchanges, transport))}


@pytest.fixture
def conformant_path() -> Path:
    return CAPTURES_DIR / "conformant.json"


@pytest.fixture
def trojan_path() -> Path:
    return CAPTURES_DIR / "trojan.json"
