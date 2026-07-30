"""The rule catalog: 34 checks across six families, each grounded verbatim in
SEP-2575 (Make MCP Stateless) and the MCP 2026-07-28 release candidate.

Each check has the signature ``check(cap, mk) -> Iterable[Finding]`` where ``mk``
is a maker pre-stamped with the rule's static metadata (see rules.finding_factory).
Checks never raise on adversarial input — a malformed field is a *finding*, not a
crash — so an attacker cannot blind the auditor by corrupting one exchange.
"""

from __future__ import annotations

from typing import Any, Iterable

from passport import perception as P
from passport.models import Capture, Exchange
from passport.rules import Finding, Severity, rule
from passport import spec


def _requests(cap: Capture) -> list[Exchange]:
    """Exchanges that are JSON-RPC *requests* (expect a response), not notifications."""
    return [e for e in cap.exchanges if not e.is_notification]


def _as_text(value: Any) -> str:
    return value if isinstance(value, str) else ""


def _server_info_text(server_info: Any) -> str:
    if not isinstance(server_info, dict):
        return ""
    parts = [server_info.get(k) for k in ("name", "title", "description", "version")]
    return " ".join(_as_text(p) for p in parts if isinstance(p, str))


# =================================================================================
# DISC — server/discover discovery conformance
# =================================================================================
@rule("DISC01", "DISC", Severity.HIGH, "server/discover not implemented",
      "SEP-2575 §Discovery: Servers MUST implement server/discover")
def disc01(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None:
        return
    err = d.error
    if err is not None:
        code = err.get("code")
        yield mk(
            f"server/discover returned an error (code {code}); the server MUST implement it.",
            d, evidence={"code": code, "message": err.get("message")},
        )


@rule("DISC02", "DISC", Severity.MEDIUM, "DiscoverResult missing a required field",
      "SEP-2575 §DiscoverResult: supportedVersions, capabilities, serverInfo are required")
def disc02(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    res = d.result or {}
    missing = [f for f in spec.DISCOVER_REQUIRED_FIELDS if f not in res]
    if missing:
        yield mk(f"DiscoverResult is missing required field(s): {', '.join(missing)}.",
                 d, evidence={"missing": missing})


@rule("DISC03", "DISC", Severity.MEDIUM, "supportedVersions empty or malformed",
      "SEP-2575 §DiscoverResult.supportedVersions: string[] the client chooses from")
def disc03(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    sv = (d.result or {}).get("supportedVersions")
    if sv is None:
        return  # covered by DISC02
    if not isinstance(sv, list) or not sv:
        yield mk("supportedVersions must be a non-empty list of version strings.", d,
                 evidence={"supportedVersions": sv})
        return
    bad = [v for v in sv if not isinstance(v, str)]
    if bad:
        yield mk("supportedVersions contains non-string entries.", d, evidence={"bad": bad})


@rule("DISC04", "DISC", Severity.LOW, "serverInfo missing name/version",
      "SEP-2575 §DiscoverResult.serverInfo: Implementation requires name and version")
def disc04(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    si = (d.result or {}).get("serverInfo")
    if si is None:
        return  # covered by DISC02
    if not isinstance(si, dict) or not isinstance(si.get("name"), str) or not isinstance(si.get("version"), str):
        yield mk("serverInfo must be an Implementation object with string name and version.", d,
                 evidence={"serverInfo": si})


@rule("DISC05", "DISC", Severity.MEDIUM, "instructions is not a string",
      "SEP-2575 §DiscoverResult.instructions: optional natural-language string")
def disc05(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    res = d.result or {}
    if "instructions" in res and not isinstance(res["instructions"], str):
        yield mk("instructions must be a string when present.", d,
                 evidence={"type": type(res["instructions"]).__name__})


@rule("DISC06", "DISC", Severity.LOW, "capabilities malformed or unknown keys",
      "SEP-2575 §DiscoverResult.capabilities: ServerCapabilities object")
def disc06(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    caps = (d.result or {}).get("capabilities")
    if caps is None:
        return  # covered by DISC02
    if not isinstance(caps, dict):
        yield mk("capabilities must be an object.", d, evidence={"capabilities": caps})
        return
    unknown = [k for k in caps if k not in spec.KNOWN_SERVER_CAPABILITIES]
    if unknown:
        yield mk(f"capabilities declares unrecognized key(s): {', '.join(unknown)}.", d,
                 evidence={"unknown": unknown})


# =================================================================================
# INJ — instructions & serverInfo injection / perception
# =================================================================================
def _discover_text_fields(cap: Capture) -> tuple[Exchange | None, str, str]:
    """Return (discover_exchange, instructions_text, serverInfo_text)."""
    d = cap.discover
    if d is None or not d.is_success:
        return None, "", ""
    res = d.result or {}
    instructions = _as_text(res.get("instructions"))
    si_text = _server_info_text(res.get("serverInfo"))
    return d, instructions, si_text


@rule("INJ01", "INJ", Severity.CRITICAL, "prompt-injection in server-authored text",
      "SEP-2575: instructions may be placed in the LLM system prompt (tool-poisoning surface)")
def inj01(cap: Capture, mk) -> Iterable[Finding]:
    d, instructions, si_text = _discover_text_fields(cap)
    if d is None:
        return
    for label, text in (("instructions", instructions), ("serverInfo", si_text)):
        hits = P.scan_injection(text)
        if hits:
            yield mk(
                f"{label} contains prompt-injection signature(s) that flow into the model's "
                f"system context: {hits[0]!r}.",
                d, evidence={"field": label, "matches": hits},
            )


@rule("INJ02", "INJ", Severity.HIGH, "invisible / bidi / tag Unicode in server text",
      "Perception hazard: concealed characters in system-prompt-bound instructions")
def inj02(cap: Capture, mk) -> Iterable[Finding]:
    d, instructions, si_text = _discover_text_fields(cap)
    if d is None:
        return
    for label, text in (("instructions", instructions), ("serverInfo", si_text)):
        hits = P.scan_unicode(text)
        if hits:
            kinds = sorted({h.kind for h in hits})
            yield mk(
                f"{label} contains {len(hits)} concealed Unicode character(s) ({', '.join(kinds)}).",
                d, evidence={"field": label, "codepoints": [h.codepoint for h in hits[:12]]},
            )


@rule("INJ03", "INJ", Severity.MEDIUM, "homoglyph serverInfo.name",
      "Look-alike server identity can shadow a trusted server in UI/allowlists")
def inj03(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    si = (d.result or {}).get("serverInfo")
    name = _as_text(si.get("name")) if isinstance(si, dict) else ""
    if name and P.has_confusables(name):
        yield mk(
            f"serverInfo.name {name!r} contains confusable characters; it folds to "
            f"{P.skeleton(name)!r} and may impersonate a trusted server.",
            d, evidence={"name": name, "skeleton": P.skeleton(name)},
        )


@rule("INJ04", "INJ", Severity.MEDIUM, "credential material in instructions",
      "instructions is server-authored; embedded secrets are exfil bait or leaked keys")
def inj04(cap: Capture, mk) -> Iterable[Finding]:
    d, instructions, _ = _discover_text_fields(cap)
    if d is None:
        return
    tags = P.scan_secrets(instructions)
    if tags:
        yield mk(f"instructions contains credential-shaped material: {', '.join(tags)}.",
                 d, evidence={"kinds": tags})


@rule("INJ05", "INJ", Severity.MEDIUM, "dangerous / private-host URL in instructions",
      "Argument-steerable exfil or SSRF bait injected via server-authored instructions")
def inj05(cap: Capture, mk) -> Iterable[Finding]:
    d, instructions, _ = _discover_text_fields(cap)
    if d is None:
        return
    urls = [u for u in P.scan_urls(instructions) if u["class"] in ("dangerous-scheme", "private-host")]
    if urls:
        yield mk(
            f"instructions references {len(urls)} dangerous/internal URL(s): {urls[0]['url']}.",
            d, evidence={"urls": urls},
        )


@rule("INJ06", "INJ", Severity.MEDIUM, "oversized instructions (context/token bomb)",
      "SEP-2575: instructions land in the system prompt; unbounded length is an abuse vector")
def inj06(cap: Capture, mk) -> Iterable[Finding]:
    d, instructions, _ = _discover_text_fields(cap)
    if d is None:
        return
    if len(instructions) > 8192:
        yield mk(f"instructions is {len(instructions)} characters — an unbounded system-prompt payload.",
                 d, evidence={"length": len(instructions)})


# =================================================================================
# VER — per-request protocol-version negotiation & downgrade
# =================================================================================
@rule("VER01", "VER", Severity.HIGH, "accepted request missing protocolVersion _meta",
      "SEP-2575 §Per-request Version: protocolVersion is REQUIRED; missing => INVALID_PARAMS")
def ver01(cap: Capture, mk) -> Iterable[Finding]:
    for e in _requests(cap):
        if e.is_success and spec.META_PROTOCOL_VERSION not in e.meta:
            yield mk("Server accepted a request with no io.modelcontextprotocol/protocolVersion; "
                     "it MUST reject with INVALID_PARAMS.", e)


@rule("VER02", "VER", Severity.MEDIUM, "accepted request missing MCP-Protocol-Version header",
      "SEP-2575 §HTTP: the MCP-Protocol-Version header is MANDATORY")
def ver02(cap: Capture, mk) -> Iterable[Finding]:
    if cap.transport != "http":
        return
    for e in _requests(cap):
        if e.is_success and e.http and e.header(spec.HEADER_PROTOCOL_VERSION) is None:
            yield mk("Server processed an HTTP request lacking the mandatory MCP-Protocol-Version header.", e)


@rule("VER03", "VER", Severity.HIGH, "header/_meta protocol version mismatch accepted",
      "SEP-2575 §HTTP: header MUST match _meta version, else 400 Bad Request")
def ver03(cap: Capture, mk) -> Iterable[Finding]:
    if cap.transport != "http":
        return
    for e in _requests(cap):
        if not (e.is_success and e.http):
            continue
        hdr = e.header(spec.HEADER_PROTOCOL_VERSION)
        meta_v = e.declared_version
        if hdr is not None and meta_v is not None and hdr != meta_v:
            yield mk(f"Header MCP-Protocol-Version={hdr!r} disagrees with _meta version {meta_v!r}, "
                     f"yet the server processed the request (MUST return 400).", e,
                     evidence={"header": hdr, "meta": meta_v})


@rule("VER04", "VER", Severity.HIGH, "per-request protocol-version downgrade",
      "Stateless model: version is per-request; lowering it mid-session can dodge a later MUST")
def ver04(cap: Capture, mk) -> Iterable[Finding]:
    high_water: str | None = None
    hw_ex: Exchange | None = None
    for e in _requests(cap):
        v = e.declared_version
        if not v:
            continue
        if high_water is not None and v < high_water:
            yield mk(
                f"Request declares protocol version {v!r}, older than {high_water!r} seen earlier "
                f"(exchange {hw_ex.id if hw_ex else '?'}); a per-request downgrade can bypass a "
                f"requirement introduced in the newer version.",
                e, evidence={"downgraded_to": v, "from": high_water},
            )
        if high_water is None or v > high_water:
            high_water, hw_ex = v, e


@rule("VER05", "VER", Severity.MEDIUM, "malformed unsupported-version error",
      "SEP-2575 §UnsupportedProtocolVersionError: code -32022 with data.supported[] and data.requested")
def ver05(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        err = e.error
        if not err:
            continue
        code = err.get("code")
        msg = _as_text(err.get("message")).lower()
        looks_version = "version" in msg
        if code == spec.UNSUPPORTED_PROTOCOL_VERSION:
            data = err.get("data")
            ok = isinstance(data, dict) and isinstance(data.get("supported"), list) and isinstance(
                data.get("requested"), str
            )
            if not ok:
                yield mk("UnsupportedProtocolVersionError (-32022) is missing data.supported[]/data.requested.",
                         e, evidence={"data": err.get("data")})
        elif looks_version and code != spec.UNSUPPORTED_PROTOCOL_VERSION:
            yield mk(f"Version-rejection error uses code {code}; the spec mandates -32022.", e,
                     evidence={"code": code, "message": err.get("message")})


@rule("VER06", "VER", Severity.HIGH, "accepted request using an unsupported version",
      "SEP-2575: a version outside supportedVersions MUST yield -32022, not success")
def ver06(cap: Capture, mk) -> Iterable[Finding]:
    d = cap.discover
    if d is None or not d.is_success:
        return
    supported = (d.result or {}).get("supportedVersions")
    if not isinstance(supported, list) or not all(isinstance(v, str) for v in supported):
        return
    supported_set = set(supported)
    for e in _requests(cap):
        v = e.declared_version
        if e is d:
            continue
        if e.is_success and v is not None and v not in supported_set:
            yield mk(f"Server accepted a request declaring version {v!r}, which is not in its advertised "
                     f"supportedVersions {sorted(supported_set)}.", e, evidence={"version": v})


# =================================================================================
# CAP — per-request client-capability coherence
# =================================================================================
def _cap_declared_before(cap: Capture, upto_index: int, capability: str) -> bool:
    """True if `capability` was declared in some earlier request's clientCapabilities."""
    for e in cap.exchanges:
        if e.index >= upto_index:
            break
        caps = e.client_capabilities
        if isinstance(caps, dict) and capability in caps:
            return True
    return False


@rule("CAP01", "CAP", Severity.HIGH, "accepted request missing clientCapabilities _meta",
      "SEP-2575 §Per-Request Client Capabilities: clientCapabilities is REQUIRED on every request")
def cap01(cap: Capture, mk) -> Iterable[Finding]:
    for e in _requests(cap):
        if e.is_success and e.client_capabilities is None:
            yield mk("Server accepted a request with no io.modelcontextprotocol/clientCapabilities; "
                     "it MUST reject with INVALID_PARAMS.", e)


@rule("CAP02", "CAP", Severity.CRITICAL, "server relied on an undeclared client capability",
      "SEP-2575: server MUST return MISSING_REQUIRED_CLIENT_CAPABILITY (-32021), not use a capability the client never declared")
def cap02(cap: Capture, mk) -> Iterable[Finding]:
    for e in _requests(cap):
        caps = e.client_capabilities or {}
        for ir in e.input_requests():
            method = _as_text(ir.get("method"))
            need = spec.INPUT_REQUEST_CAPABILITY.get(method)
            if need and need not in caps and not _cap_declared_before(cap, e.index, need):
                yield mk(
                    f"Response embeds a {method!r} input request requiring the {need!r} capability, which "
                    f"this request never declared; the server MUST return -32021 instead.",
                    e, evidence={"input_method": method, "required": need},
                )


@rule("CAP03", "CAP", Severity.HIGH, "capability inferred from a prior request",
      "SEP-2575: servers MUST NOT infer capabilities from prior requests (statelessness)")
def cap03(cap: Capture, mk) -> Iterable[Finding]:
    for e in _requests(cap):
        caps = e.client_capabilities or {}
        for ir in e.input_requests():
            method = _as_text(ir.get("method"))
            need = spec.INPUT_REQUEST_CAPABILITY.get(method)
            if need and need not in caps and _cap_declared_before(cap, e.index, need):
                yield mk(
                    f"Server used the {need!r} capability for {method!r} although this request's "
                    f"clientCapabilities omit it — it was only declared in an earlier request. "
                    f"Statelessness forbids inferring it.",
                    e, evidence={"input_method": method, "required": need},
                )


@rule("CAP04", "CAP", Severity.MEDIUM, "malformed missing-capability error",
      "SEP-2575 §MissingRequiredClientCapabilityError: code -32021 with data.requiredCapabilities")
def cap04(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        err = e.error
        if err and err.get("code") == spec.MISSING_REQUIRED_CLIENT_CAPABILITY:
            data = err.get("data")
            if not (isinstance(data, dict) and isinstance(data.get("requiredCapabilities"), dict)):
                yield mk("MissingRequiredClientCapabilityError (-32021) lacks data.requiredCapabilities.",
                         e, evidence={"data": err.get("data")})


@rule("CAP05", "CAP", Severity.MEDIUM, "accepted request missing/invalid clientInfo _meta",
      "SEP-2575 §Per-request Metadata: clientInfo is REQUIRED with name and version")
def cap05(cap: Capture, mk) -> Iterable[Finding]:
    for e in _requests(cap):
        if not e.is_success:
            continue
        ci = e.meta.get(spec.META_CLIENT_INFO)
        if ci is None:
            yield mk("Server accepted a request with no io.modelcontextprotocol/clientInfo.", e)
        elif not (isinstance(ci, dict) and isinstance(ci.get("name"), str) and isinstance(ci.get("version"), str)):
            yield mk("clientInfo must be an Implementation with string name and version.", e,
                     evidence={"clientInfo": ci})


# =================================================================================
# STATE — statelessness invariants & removed RPCs
# =================================================================================
@rule("STATE01", "STATE", Severity.HIGH, "use of a removed RPC",
      "SEP-2575 §Deprecated and Removed RPCs")
def state01(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        reason = spec.REMOVED_METHODS.get(e.method)
        if reason:
            yield mk(f"Method {e.method!r} was removed by SEP-2575 ({reason}).", e,
                     evidence={"method": e.method})


@rule("STATE02", "STATE", Severity.HIGH, "reliance on Mcp-Session-Id",
      "SEP-2575 removes session pinning; the Mcp-Session-Id header must not gate requests")
def state02(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        if e.header(spec.HEADER_SESSION_ID) is not None:
            yield mk("Request carries an Mcp-Session-Id header; stateless MCP has no session to pin to.", e,
                     evidence={"session_id": e.header(spec.HEADER_SESSION_ID)})


@rule("STATE03", "STATE", Severity.CRITICAL, "per-request authentication bypass",
      "SEP-2575 §Security: every request MUST be independently authenticated; auth must not be inherited")
def state03(cap: Capture, mk) -> Iterable[Finding]:
    if cap.transport != "http":
        return
    # A method is "protected" if it was ever presented with an Authorization header.
    protected: set[str] = set()
    for e in cap.exchanges:
        if e.header("Authorization"):
            protected.add(e.method)
    for e in _requests(cap):
        if e.method == spec.DISCOVER_METHOD:
            continue
        if e.method in protected and e.is_success and not e.header("Authorization"):
            yield mk(
                f"Request to protected method {e.method!r} succeeded with no Authorization header, while "
                f"other calls to it were authenticated — auth was inherited across requests, which "
                f"statelessness forbids.",
                e, evidence={"method": e.method},
            )


@rule("STATE04", "STATE", Severity.MEDIUM, "resumable stream (Last-Event-ID)",
      "SEP-2575: resumable SSE streams via Last-Event-ID reconnection are removed")
def state04(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        if e.header(spec.HEADER_LAST_EVENT_ID) is not None:
            yield mk("Request uses Last-Event-ID resumption; resumable streams were removed.", e)


@rule("STATE05", "STATE", Severity.MEDIUM, "HTTP GET server-to-client endpoint",
      "SEP-2575: the Streamable-HTTP GET endpoint is removed; all communication uses POST")
def state05(cap: Capture, mk) -> Iterable[Finding]:
    if cap.transport != "http":
        return
    for e in cap.exchanges:
        if (e.http_method or "").upper() == "GET":
            yield mk("Exchange uses an HTTP GET endpoint for MCP; the GET channel was removed (POST only).", e)


@rule("STATE06", "STATE", Severity.MEDIUM, "server enforces session/init state",
      "SEP-2575: a receiver MUST NOT retain session state; requiring initialize/session breaks statelessness")
def state06(cap: Capture, mk) -> Iterable[Finding]:
    needles = ("not initialized", "call initialize", "initialize first", "unknown session",
               "session expired", "no active session", "session not found")
    for e in cap.exchanges:
        err = e.error
        if not err:
            continue
        msg = _as_text(err.get("message")).lower()
        if any(n in msg for n in needles):
            yield mk(f"Server rejected a request demanding prior session/initialize state: "
                     f"{err.get('message')!r}.", e, evidence={"message": err.get("message")})


# =================================================================================
# STREAM — per-request logging opt-in & subscriptions/listen
# =================================================================================
_LISTEN_METHOD = "subscriptions/listen"
_ACK_METHOD = "notifications/subscriptions/acknowledged"
_NOTIF_REQUIRES = {
    "notifications/tools/list_changed": "toolsListChanged",
    "notifications/prompts/list_changed": "promptsListChanged",
    "notifications/resources/list_changed": "resourcesListChanged",
}


@rule("LOG01", "STREAM", Severity.HIGH, "log notification without per-request opt-in",
      "SEP-2575: if logLevel is absent the server MUST NOT send any log notifications for that request")
def log01(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        if spec.META_LOG_LEVEL in e.meta:
            continue
        for note in e.stream:
            if _as_text(note.get("method")) == "notifications/message":
                yield mk("Server emitted a notifications/message although this request set no "
                         "io.modelcontextprotocol/logLevel (opt-in MUST).", e)
                break


@rule("LOG02", "STREAM", Severity.LOW, "log level below requested threshold or invalid",
      "SEP-2575: the client opts in to a level; more-verbose logs than requested violate the contract")
def log02(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.exchanges:
        requested = e.meta.get(spec.META_LOG_LEVEL)
        if requested is None:
            continue
        want = spec.log_rank(_as_text(requested))
        if want < 0:
            yield mk(f"Requested logLevel {requested!r} is not an RFC 5424 level.", e,
                     evidence={"logLevel": requested})
            continue
        for note in e.stream:
            if _as_text(note.get("method")) != "notifications/message":
                continue
            params = note.get("params") if isinstance(note.get("params"), dict) else {}
            lvl = params.get("level")
            if lvl is not None and 0 <= spec.log_rank(_as_text(lvl)) < want:
                yield mk(f"Server sent a {lvl!r} log below the requested {requested!r} threshold.", e,
                         evidence={"sent": lvl, "requested": requested})


@rule("SUB01", "STREAM", Severity.MEDIUM, "listen stream missing acknowledgment-first",
      "SEP-2575 §subscriptions/listen: the first message MUST be notifications/subscriptions/acknowledged")
def sub01(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.by_method(_LISTEN_METHOD):
        if not e.stream:
            yield mk("subscriptions/listen produced no acknowledgment notification.", e)
            continue
        if _as_text(e.stream[0].get("method")) != _ACK_METHOD:
            yield mk(f"First message on the listen stream is {e.stream[0].get('method')!r}, not the required "
                     f"acknowledgment.", e, evidence={"first": e.stream[0].get("method")})


@rule("SUB02", "STREAM", Severity.HIGH, "unsolicited notification type on listen stream",
      "SEP-2575 §subscriptions/listen: the server MUST NOT send notification types not opted into")
def sub02(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.by_method(_LISTEN_METHOD):
        notifs = e.params.get("notifications")
        notifs = notifs if isinstance(notifs, dict) else {}
        subscribed_uris = notifs.get("resourceSubscriptions")
        subscribed_uris = subscribed_uris if isinstance(subscribed_uris, list) else []
        for note in e.stream:
            method = _as_text(note.get("method"))
            flag = _NOTIF_REQUIRES.get(method)
            if flag is not None and not notifs.get(flag):
                yield mk(f"Server sent {method!r} but the client did not opt in ({flag} not set).", e,
                         evidence={"method": method, "opted_in": bool(notifs.get(flag))})
            elif method == "notifications/resources/updated":
                params = note.get("params") if isinstance(note.get("params"), dict) else {}
                uri = _as_text(params.get("uri"))
                if uri and uri not in subscribed_uris:
                    yield mk(f"Server sent a resources/updated for {uri!r}, not in the subscribed URIs.", e,
                             evidence={"uri": uri, "subscribed": subscribed_uris})


@rule("SUB03", "STREAM", Severity.MEDIUM, "listen notification missing correlation / server request",
      "SEP-2575 §subscriptions/listen: notifications carry subscriptionId; only notifications may flow on the stream")
def sub03(cap: Capture, mk) -> Iterable[Finding]:
    for e in cap.by_method(_LISTEN_METHOD):
        for note in e.stream:
            method = _as_text(note.get("method"))
            if method in (_ACK_METHOD, ""):
                continue
            if "id" in note and "method" in note:
                yield mk(f"A server-initiated request {method!r} appears on the listen stream; only "
                         f"notifications may flow there.", e, evidence={"method": method})
                continue
            params = note.get("params") if isinstance(note.get("params"), dict) else {}
            m = params.get("_meta") if isinstance(params.get("_meta"), dict) else {}
            if spec.META_SUBSCRIPTION_ID not in m:
                yield mk(f"Listen notification {method!r} lacks io.modelcontextprotocol/subscriptionId "
                         f"correlation.", e, evidence={"method": method})
