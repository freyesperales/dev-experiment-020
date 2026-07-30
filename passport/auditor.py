"""Audit engine: run every registered rule against a capture and collect findings.

Importing this module imports ``passport.checks``, which is what actually
registers the rule catalog via the ``@rule`` decorator.
"""

from __future__ import annotations

from typing import List

from passport.models import Capture
from passport.rules import Finding, RULES, finding_factory

# Side-effect import: registers all rules into RULES.
from passport import checks as _checks  # noqa: F401


def audit(cap: Capture) -> List[Finding]:
    """Run all rules over the capture and return findings in deterministic order.

    A defensive boundary wraps each rule: a bug in one check can never abort the
    whole audit, and the failure surfaces as a traceable meta-finding instead of a
    silent gap.
    """
    findings: list[Finding] = []
    for r in RULES:
        mk = finding_factory(r)
        try:
            for f in r.check(cap, mk):
                findings.append(f)
        except Exception as exc:  # pragma: no cover - defensive; checks aim never to raise
            findings.append(
                Finding(
                    rule_id=r.rule_id,
                    family=r.family,
                    severity=r.severity,
                    title=f"[rule error] {r.title}",
                    detail=f"rule {r.rule_id} raised {type(exc).__name__}: {exc}",
                    spec_ref=r.spec_ref,
                )
            )
    # Stable ordering: severity desc, then family order, then rule id, then exchange.
    from passport.rules import FAMILIES

    fam_order = list(FAMILIES)
    findings.sort(
        key=lambda f: (
            -int(f.severity),
            fam_order.index(f.family) if f.family in fam_order else 99,
            f.rule_id,
            f.exchange_index if f.exchange_index is not None else -1,
        )
    )
    return findings
