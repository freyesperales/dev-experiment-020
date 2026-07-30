"""Frozen constants transcribed from SEP-2575 (Make MCP Stateless, Final) and the
MCP 2026-07-28 release candidate.

Keeping every spec literal in one module makes the audit rules auditable in turn:
each constant carries the sentence from the SEP that motivates it.
"""

from __future__ import annotations

# --- Protocol version identifiers -------------------------------------------------
# The stateless model is introduced by the 2026-07-28 RC ("vPost" in the SEP).
STATELESS_VERSION = "2026-07-28"
# Versions that still require the legacy initialize handshake ("vPrev").
LEGACY_VERSIONS = frozenset({"2024-11-05", "2025-03-26", "2025-06-18"})

# --- Reverse-DNS _meta keys carried on every request (RequestMetaObject) ----------
# "metadata previously negotiated during the handshake must now be included with
#  every request."
META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion"   # string, REQUIRED
META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo"             # Implementation, REQUIRED
META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities"  # ClientCapabilities, REQUIRED
META_LOG_LEVEL = "io.modelcontextprotocol/logLevel"                 # LoggingLevel, OPTIONAL
META_SUBSCRIPTION_ID = "io.modelcontextprotocol/subscriptionId"     # correlation for listen notifications

REQUIRED_META_FIELDS = (META_PROTOCOL_VERSION, META_CLIENT_INFO, META_CLIENT_CAPABILITIES)

# --- Mandatory HTTP headers -------------------------------------------------------
HEADER_PROTOCOL_VERSION = "MCP-Protocol-Version"   # MANDATORY, MUST match _meta version
HEADER_MCP_METHOD = "Mcp-Method"
HEADER_MCP_NAME = "Mcp-Name"
HEADER_SESSION_ID = "Mcp-Session-Id"               # REMOVED by SEP-2575; presence is a smell
HEADER_LAST_EVENT_ID = "Last-Event-ID"             # resumable streams REMOVED

# --- JSON-RPC / spec error codes --------------------------------------------------
METHOD_NOT_FOUND = -32601
INVALID_PARAMS = -32602
UNSUPPORTED_PROTOCOL_VERSION = -32022     # DiscoverResult / per-request version error
MISSING_REQUIRED_CLIENT_CAPABILITY = -32021

# --- RPCs the SEP explicitly REMOVED. Using any of them breaks the stateless model.
REMOVED_METHODS = {
    "initialize": "handshake removed; version negotiation is per-request",
    "notifications/initialized": "handshake removed",
    "logging/setLevel": "replaced by per-request io.modelcontextprotocol/logLevel",
    "roots/list": "roots now fetched on demand via the MRTR ListRootsRequest",
    "notifications/roots/list_changed": "roots fetched on demand; no change notification",
    "resources/subscribe": "replaced by subscriptions/listen resourceSubscriptions",
    "resources/unsubscribe": "replaced by subscriptions/listen",
    "ping": "removed in both directions; normal RPCs prove liveness",
}

# --- server/discover (DiscoverResult) required fields -----------------------------
DISCOVER_METHOD = "server/discover"
DISCOVER_REQUIRED_FIELDS = ("supportedVersions", "capabilities", "serverInfo")
DISCOVER_OPTIONAL_FIELDS = ("instructions",)

# Known server-capability keys (2026-07-28). Unknown keys are advisory, not fatal.
KNOWN_SERVER_CAPABILITIES = frozenset(
    {"tools", "prompts", "resources", "completions", "logging", "tasks", "experimental"}
)
# Known client-capability keys used to reason about server-to-client interactions.
KNOWN_CLIENT_CAPABILITIES = frozenset({"sampling", "elicitation", "roots", "experimental"})

# Map an embedded server-to-client input-request method to the client capability
# it REQUIRES. A server that embeds one of these without the matching per-request
# capability MUST instead have returned MISSING_REQUIRED_CLIENT_CAPABILITY.
INPUT_REQUEST_CAPABILITY = {
    "sampling/createMessage": "sampling",
    "elicitation/create": "elicitation",
    "roots/list": "roots",
}

# --- RFC 5424 logging levels, ordered least->most severe --------------------------
LOG_LEVELS = ("debug", "info", "notice", "warning", "error", "critical", "alert", "emergency")


def log_rank(level: str) -> int:
    """Return the severity rank of an RFC 5424 level, or -1 if unknown."""
    try:
        return LOG_LEVELS.index(str(level).lower())
    except ValueError:
        return -1


def is_stateless_version(version: str | None) -> bool:
    """True when the declared version is the stateless 2026-07-28-or-later line.

    Version identifiers are ISO date strings, so lexicographic comparison against
    the stateless cutover date is a correct total order.
    """
    if not version or not isinstance(version, str):
        return False
    return version >= STATELESS_VERSION
