"""Capture model + strict loader for stateless-MCP session captures.

A *capture* is a passively recorded, ordered list of stateless request/response
exchanges (HTTP or STDIO). ``passport`` never talks to a live server; it only
replays what a proxy/tap recorded, so the audit is reproducible and offline.

Capture schema (JSON)::

    {
      "transport": "http" | "stdio",
      "exchanges": [
        {
          "id": "e1",
          "http": {                     # omitted for stdio
            "method": "POST",
            "path": "/mcp",
            "status": 200,
            "headers": {"MCP-Protocol-Version": "2026-07-28", ...}
          },
          "request":  { "jsonrpc": "2.0", "id": 1, "method": "tools/call",
                        "params": { ..., "_meta": { ... } } },
          "response": { "jsonrpc": "2.0", "id": 1, "result": { ... } },
          "stream":   [ { "jsonrpc": "2.0", "method": "notifications/message",
                          "params": { ... } }, ... ]   # optional SSE notifications
        }
      ]
    }

Loading is deliberately strict: a structurally broken capture is an operator
error, not something to silently paper over, so it raises ``CaptureError`` with a
precise, traceable message rather than degrading.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


class CaptureError(ValueError):
    """Raised when a capture file is missing, unreadable, or structurally invalid."""


def _require(cond: bool, msg: str) -> None:
    if not cond:
        raise CaptureError(msg)


@dataclass(frozen=True)
class Exchange:
    """A single stateless request/response pair plus any streamed notifications."""

    index: int
    id: str
    http: dict[str, Any] | None
    request: dict[str, Any]
    response: dict[str, Any]
    stream: list[dict[str, Any]]

    # -- request-side accessors ---------------------------------------------------
    @property
    def method(self) -> str:
        return str(self.request.get("method", ""))

    @property
    def params(self) -> dict[str, Any]:
        p = self.request.get("params")
        return p if isinstance(p, dict) else {}

    @property
    def meta(self) -> dict[str, Any]:
        m = self.params.get("_meta")
        return m if isinstance(m, dict) else {}

    @property
    def is_notification(self) -> bool:
        return "id" not in self.request

    # -- http-side accessors ------------------------------------------------------
    @property
    def headers(self) -> dict[str, Any]:
        if not self.http:
            return {}
        h = self.http.get("headers")
        return h if isinstance(h, dict) else {}

    def header(self, name: str) -> str | None:
        """Case-insensitive header lookup (HTTP header names are case-insensitive)."""
        target = name.lower()
        for k, v in self.headers.items():
            if str(k).lower() == target:
                return None if v is None else str(v)
        return None

    @property
    def http_status(self) -> int | None:
        if not self.http:
            return None
        s = self.http.get("status")
        return s if isinstance(s, int) else None

    @property
    def http_method(self) -> str | None:
        if not self.http:
            return None
        m = self.http.get("method")
        return str(m) if m is not None else None

    @property
    def http_path(self) -> str | None:
        if not self.http:
            return None
        p = self.http.get("path")
        return str(p) if p is not None else None

    # -- response-side accessors --------------------------------------------------
    @property
    def result(self) -> dict[str, Any] | None:
        r = self.response.get("result")
        return r if isinstance(r, dict) else None

    @property
    def error(self) -> dict[str, Any] | None:
        e = self.response.get("error")
        return e if isinstance(e, dict) else None

    @property
    def is_success(self) -> bool:
        """True when the server accepted and processed the request."""
        return self.error is None and self.response.get("result") is not None

    @property
    def declared_version(self) -> str | None:
        from passport.spec import META_PROTOCOL_VERSION

        v = self.meta.get(META_PROTOCOL_VERSION)
        return v if isinstance(v, str) else None

    @property
    def client_capabilities(self) -> dict[str, Any] | None:
        """The per-request clientCapabilities, or None when the field is absent.

        None (absent) and {} (declared-empty) are *different*: absent is a missing
        required field, empty means "I support no optional capabilities".
        """
        from passport.spec import META_CLIENT_CAPABILITIES

        c = self.meta.get(META_CLIENT_CAPABILITIES)
        return c if isinstance(c, dict) else (None if META_CLIENT_CAPABILITIES not in self.meta else {})

    def input_requests(self) -> list[dict[str, Any]]:
        """Server-to-client input requests embedded in an IncompleteResult.

        Per SEP-2322/SEP-2575, sampling/elicitation/listRoots are not independent
        requests; they are embedded in the result and governed by the per-request
        clientCapabilities. We accept a list under ``inputRequests``.
        """
        res = self.result
        if not res:
            return []
        reqs = res.get("inputRequests")
        return [r for r in reqs if isinstance(r, dict)] if isinstance(reqs, list) else []


@dataclass
class Capture:
    """A parsed, ordered stateless-MCP session capture."""

    transport: str
    exchanges: list[Exchange]
    source: str = ""
    raw: dict[str, Any] = field(default_factory=dict)

    def by_method(self, method: str) -> list[Exchange]:
        return [e for e in self.exchanges if e.method == method]

    @property
    def discover(self) -> Exchange | None:
        from passport.spec import DISCOVER_METHOD

        found = self.by_method(DISCOVER_METHOD)
        return found[0] if found else None


def load_capture(path: str | Path) -> Capture:
    """Load and structurally validate a capture file. Raises CaptureError on any
    malformity so bugs are traceable rather than silent."""
    p = Path(path)
    _require(p.exists(), f"capture file not found: {p}")
    try:
        text = p.read_text(encoding="utf-8")
    except OSError as exc:  # pragma: no cover - filesystem-dependent
        raise CaptureError(f"cannot read capture {p}: {exc}") from exc
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise CaptureError(f"capture {p} is not valid JSON at line {exc.lineno} col {exc.colno}: {exc.msg}") from exc
    return parse_capture(data, source=str(p))


def parse_capture(data: Any, source: str = "<memory>") -> Capture:
    """Validate an already-decoded capture object."""
    _require(isinstance(data, dict), f"{source}: top level must be a JSON object")
    transport = data.get("transport", "http")
    _require(transport in ("http", "stdio"), f"{source}: transport must be 'http' or 'stdio', got {transport!r}")

    raw_exchanges = data.get("exchanges")
    _require(isinstance(raw_exchanges, list), f"{source}: 'exchanges' must be a list")

    exchanges: list[Exchange] = []
    for i, ex in enumerate(raw_exchanges):
        _require(isinstance(ex, dict), f"{source}: exchange #{i} must be an object")
        req = ex.get("request")
        _require(isinstance(req, dict), f"{source}: exchange #{i} missing object 'request'")
        resp = ex.get("response")
        _require(isinstance(resp, dict), f"{source}: exchange #{i} missing object 'response'")
        http = ex.get("http")
        _require(http is None or isinstance(http, dict), f"{source}: exchange #{i} 'http' must be an object")
        stream = ex.get("stream", [])
        _require(isinstance(stream, list), f"{source}: exchange #{i} 'stream' must be a list")
        for j, note in enumerate(stream):
            _require(isinstance(note, dict), f"{source}: exchange #{i} stream[{j}] must be an object")
        exchanges.append(
            Exchange(
                index=i,
                id=str(ex.get("id", f"e{i}")),
                http=http,
                request=req,
                response=resp,
                stream=list(stream),
            )
        )
    return Capture(transport=transport, exchanges=exchanges, source=source, raw=data)
