# RESEARCH.md — signals behind Experiment 020 (passport)

Frontier sweep run 2026-07-30. The dominant signal was unambiguous: **two days earlier, on 2026-07-28, MCP shipped its largest revision since launch — SEP-2575 made the protocol stateless and removed the `initialize`/`initialized` handshake.** That reshaped the idea from "audit the handshake" into "audit the thing that replaced the handshake," on the freshest possible target.

## Primary signals

1. **The 2026-07-28 MCP Specification Release Candidate** — official MCP blog.
   https://blog.modelcontextprotocol.io/posts/2026-07-28-release-candidate/
   *Why it matters:* The RC that introduces the stateless model, `server/discover`, per-request `_meta`, and the 12-month deprecation policy. Landed 2 days before this run — a live, high-impact frontier event.

2. **SEP-2575: Make MCP Stateless (Final)** — the authoritative spec text.
   https://modelcontextprotocol.io/seps/2575-stateless-mcp
   *Why it matters:* Source of every literal `passport` audits: the `io.modelcontextprotocol/{protocolVersion,clientInfo,clientCapabilities,logLevel}` `_meta` keys; the mandatory `MCP-Protocol-Version` header MUST-match rule; `UnsupportedProtocolVersionError` (`-32022`) and `MissingRequiredClientCapabilityError` (`-32021`) shapes; the `DiscoverResult` fields including the system-prompt-bound `instructions`; the removed-RPC list (`initialize`, `ping`, `logging/setLevel`, `roots/list`, `resources/subscribe`…); `subscriptions/listen`; and the security clause "every request must be independently authenticated."

3. **"MCP Drops Sessions in Its Largest Revision Yet"** — XenoSpectrum.
   https://xenospectrum.com/en/mcp-2026-stateless-release/
   *Why it matters:* Frames the scale of the change and the load-balancing / horizontal-scaling motivation — context for why servers will rush to "look stateless" while still leaking state (exactly what STATE01–06 catch).

4. **"MCP goes stateless: the initialize handshake and session id are gone"** — AGORÀ Intelligence.
   https://agora-intelligence.com/en/blog/leon-mcp-stateless-spec-2026/
   *Why it matters:* Confirms removal of both the handshake and `Mcp-Session-Id` (STATE02) and the move to per-request headers.

5. **"MCP goes stateless on Monday — what breaks and what to do"** — Luke Oliff.
   https://lukeocodes.dev/mcp-goes-stateless
   *Why it matters:* Migration-pain catalogue; enumerates exactly the backward-compat seams (dual-stack servers still answering `initialize`) that produce STATE01 findings during the transition window.

6. **"MCP Is Going Stateless. Here's What That Means"** — Arcade.dev.
   https://www.arcade.dev/blog/mcp-going-stateless/
   *Why it matters:* Independent confirmation that `server/discover` doubles as a version/back-compat probe, motivating the DISC family and VER06.

7. **The Handshake: initialize, Capabilities, and Version Negotiation** — IMTI.
   https://imti.co/mcp-handshake-lifecycle/
   *Why it matters:* Baseline of the *old* stateful lifecycle — the delta against this is precisely `passport`'s scope.

## Security-context signals

8. **New Prompt Injection Attack Vectors Through MCP Sampling** — Unit 42 (Palo Alto).
   https://unit42.paloaltonetworks.com/model-context-protocol-attack-vectors/
   *Why it matters:* Establishes server-authored text → model-context injection as a real, named class. The `instructions` field (now on `server/discover`) is the same surface — the basis for INJ01/INJ02.

9. **MCP Security Vulnerabilities: Preventing Prompt Injection and Tool Poisoning in 2026** — Practical DevSecOps.
   https://www.practical-devsecops.com/mcp-security-vulnerabilities/
   *Why it matters:* "A tool description is data the LLM reads as an instruction." Generalises directly to the `instructions` string a client may fold into its system prompt.

10. **Systematization of Knowledge: Security & Safety in the MCP Ecosystem** — arXiv 2512.08290.
    https://arxiv.org/pdf/2512.08290
    *Why it matters:* SoK confirming the audited channels (capabilities, metadata, injection) are recognised attack surfaces, and that lifecycle/negotiation had been under-studied relative to tools/prompts.

11. **A Timeline of Model Context Protocol Security Breaches** — AuthZed.
    https://authzed.com/blog/timeline-mcp-breaches
    *Why it matters:* Real incidents where trusting negotiated/server-supplied metadata led to compromise — the motivation for treating `serverInfo`/`instructions`/capabilities as untrusted (INJ, DISC).

12. **MCP 2025-06-18 Spec Update** — ForgeCode; and version timeline — hidekazu-konishi.com.
    https://forgecode.dev/blog/mcp-spec-updates/ · https://hidekazu-konishi.com/entry/mcp_specification_version_timeline.html
    *Why it matters:* Establishes that the `MCP-Protocol-Version` header became mandatory in 2025-06-18 (SHOULD→MUST on respecting the negotiated version) and that absent-header fallback is to 2025-03-26 — the seam VER02/VER04 audit now that version is per-request.

13. **MCPGuard / MCPXKIT / MCPGuard vuln-detection tooling** — arXiv 2510.23673, 2508.12538.
    https://arxiv.org/pdf/2510.23673 · https://arxiv.org/pdf/2508.12538
    *Why it matters:* Confirms an active tooling frontier for MCP security, and a gap: these target tool/server code and message content, not the *stateless lifecycle contract* SEP-2575 just created — the niche `passport` fills.

## Novelty check against the ledger (experiments 001–019)

Every prior entry audits a **content/message channel or capability** the handshake used to set up: tools, prompts, resources, roots, sampling, elicitation, authorization (OAuth), tasks, MRT, completion. None audit the **lifecycle / negotiation layer**, and none could — until SEP-2575 turned that layer into a per-request, statically-inspectable credential surface on 2026-07-28. `passport` is materially different from all 19: it is the first entry on the **connection lifecycle** itself, and specifically on the stateless model that *replaced* the very `initialize` handshake the series had been auditing the downstream of.
