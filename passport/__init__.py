"""passport — offline, LLM-free safety & conformance auditor for the stateless
MCP lifecycle (SEP-2575, MCP 2026-07-28 release candidate).

The 2026-07-28 release candidate removed the ``initialize``/``initialized``
handshake and unbundled it into three stateless mechanisms:

* a per-request ``_meta`` credential set (``io.modelcontextprotocol/protocolVersion``,
  ``.../clientInfo``, ``.../clientCapabilities``, ``.../logLevel``),
* a ``server/discover`` RPC advertising ``supportedVersions``, ``capabilities``,
  ``serverInfo`` and the system-prompt-bound ``instructions`` string, and
* per-request version negotiation via the mandatory ``MCP-Protocol-Version`` header.

``passport`` passively replays a captured stateless session and grades whether the
server honoured the new contract and whether it weaponised the newly per-request
credential surface. Pure standard library; no network, no model, no secrets.
"""

from passport.models import Capture, Exchange, load_capture, CaptureError
from passport.rules import Finding, Severity, RULES, Rule
from passport.auditor import audit
from passport.report import Report, score_findings, render_text, render_json

__all__ = [
    "Capture",
    "Exchange",
    "load_capture",
    "CaptureError",
    "Finding",
    "Severity",
    "Rule",
    "RULES",
    "audit",
    "Report",
    "score_findings",
    "render_text",
    "render_json",
]

__version__ = "0.1.0"
