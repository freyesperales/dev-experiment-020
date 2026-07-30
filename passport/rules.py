"""Rule registry, severity model, and the ``Finding`` record.

Every check is a plain function ``check(cap) -> Iterable[Finding]`` registered
under a stable rule id. The registry is ordered by family then id so reports are
deterministic across runs — a property the test-suite relies on.
"""

from __future__ import annotations

import enum
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable


class Severity(enum.IntEnum):
    """Ordered severities; the integer value is also the score penalty weight."""

    LOW = 3
    MEDIUM = 8
    HIGH = 20
    CRITICAL = 40

    @property
    def label(self) -> str:
        return self.name


# The six rule families, in report order.
FAMILIES: dict[str, str] = {
    "DISC": "server/discover discovery conformance",
    "INJ": "instructions & serverInfo injection / perception",
    "VER": "per-request protocol-version negotiation & downgrade",
    "CAP": "per-request client-capability coherence",
    "STATE": "statelessness invariants & removed RPCs",
    "STREAM": "per-request logging opt-in & subscriptions/listen",
}


@dataclass(frozen=True)
class Finding:
    """A single detected defect, anchored to the exchange that produced it."""

    rule_id: str
    family: str
    severity: Severity
    title: str
    detail: str
    exchange_index: int | None = None
    exchange_id: str | None = None
    spec_ref: str = ""
    evidence: Any = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "family": self.family,
            "severity": self.severity.label,
            "title": self.title,
            "detail": self.detail,
            "exchange_index": self.exchange_index,
            "exchange_id": self.exchange_id,
            "spec_ref": self.spec_ref,
            "evidence": self.evidence,
        }


CheckFn = Callable[[Any], Iterable[Finding]]


@dataclass(frozen=True)
class Rule:
    rule_id: str
    family: str
    severity: Severity
    title: str
    spec_ref: str
    check: CheckFn


# Populated by the @rule decorator in checks.py.
RULES: list[Rule] = []
_SEEN_IDS: set[str] = set()


def rule(rule_id: str, family: str, severity: Severity, title: str, spec_ref: str = "") -> Callable[[CheckFn], CheckFn]:
    """Register a check function as a rule. Enforces unique ids and known families."""

    if family not in FAMILIES:
        raise ValueError(f"unknown rule family {family!r} for {rule_id}")
    if rule_id in _SEEN_IDS:
        raise ValueError(f"duplicate rule id {rule_id!r}")

    def deco(fn: CheckFn) -> CheckFn:
        _SEEN_IDS.add(rule_id)
        RULES.append(Rule(rule_id, family, severity, title, spec_ref, fn))
        # keep deterministic ordering: family order, then id
        RULES.sort(key=lambda r: (list(FAMILIES).index(r.family), r.rule_id))

        def _wrapped(cap: Any) -> Iterable[Finding]:
            return fn(cap)

        _wrapped.rule_id = rule_id  # type: ignore[attr-defined]
        return _wrapped

    return deco


def finding_factory(r: Rule):
    """Return a helper that stamps a Finding with a rule's static metadata."""

    def make(detail: str, ex=None, evidence: Any = None) -> Finding:
        return Finding(
            rule_id=r.rule_id,
            family=r.family,
            severity=r.severity,
            title=r.title,
            detail=detail,
            exchange_index=getattr(ex, "index", None),
            exchange_id=getattr(ex, "id", None),
            spec_ref=r.spec_ref,
            evidence=evidence,
        )

    return make
