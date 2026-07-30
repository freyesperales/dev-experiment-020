"""Scoring, grading, and rendering of audit results.

Scoring is severity-weighted and deterministic: start at 100 and subtract each
finding's severity weight (LOW 3, MEDIUM 8, HIGH 20, CRITICAL 40), floored at 0.
The CI gate fails when the score drops below ``min_score`` OR any finding is at or
above ``fail_at`` severity — so a single CRITICAL fails CI regardless of score.
"""

from __future__ import annotations

from dataclasses import dataclass, field
import json
from typing import Any

from passport.rules import Finding, Severity, FAMILIES


def grade_for(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 80:
        return "B"
    if score >= 70:
        return "C"
    if score >= 60:
        return "D"
    return "F"


@dataclass
class Report:
    findings: list[Finding]
    score: int
    grade: str
    counts: dict[str, int]
    family_counts: dict[str, int]
    source: str = ""
    passed: bool = True
    min_score: int = 90
    fail_at: Severity = Severity.HIGH

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source,
            "score": self.score,
            "grade": self.grade,
            "passed": self.passed,
            "gate": {"min_score": self.min_score, "fail_at": self.fail_at.label},
            "counts": self.counts,
            "family_counts": self.family_counts,
            "findings": [f.to_dict() for f in self.findings],
        }


def score_findings(
    findings: list[Finding],
    source: str = "",
    min_score: int = 90,
    fail_at: Severity = Severity.HIGH,
) -> Report:
    score = 100
    counts = {s.label: 0 for s in Severity}
    family_counts = {fam: 0 for fam in FAMILIES}
    worst = 0
    for f in findings:
        score -= int(f.severity)
        counts[f.severity.label] += 1
        family_counts[f.family] = family_counts.get(f.family, 0) + 1
        worst = max(worst, int(f.severity))
    score = max(0, score)
    grade = grade_for(score)
    passed = score >= min_score and worst < int(fail_at)
    return Report(
        findings=findings,
        score=score,
        grade=grade,
        counts=counts,
        family_counts=family_counts,
        source=source,
        passed=passed,
        min_score=min_score,
        fail_at=fail_at,
    )


# -- Rendering --------------------------------------------------------------------
_SEV_ORDER = [Severity.CRITICAL, Severity.HIGH, Severity.MEDIUM, Severity.LOW]


def render_text(report: Report, color: bool = False) -> str:
    def c(code: str, s: str) -> str:
        return f"\033[{code}m{s}\033[0m" if color else s

    lines: list[str] = []
    lines.append("=" * 72)
    lines.append(f"passport — stateless MCP (SEP-2575) audit")
    if report.source:
        lines.append(f"capture: {report.source}")
    lines.append("=" * 72)
    verdict = "PASS" if report.passed else "FAIL"
    vcode = "32" if report.passed else "31"
    lines.append(f"score: {report.score}/100   grade: {report.grade}   gate: {c(vcode, verdict)}")
    total = sum(report.counts.values())
    lines.append(
        "findings: "
        + f"{total} total  "
        + "  ".join(f"{s.label}={report.counts[s.label]}" for s in _SEV_ORDER)
    )
    fam_line = "  ".join(
        f"{fam}={report.family_counts.get(fam, 0)}" for fam in FAMILIES if report.family_counts.get(fam, 0)
    )
    if fam_line:
        lines.append("families: " + fam_line)
    lines.append("-" * 72)

    if not report.findings:
        lines.append("no findings — capture is conformant.")
    for f in report.findings:
        sev_code = {"CRITICAL": "1;31", "HIGH": "31", "MEDIUM": "33", "LOW": "36"}[f.severity.label]
        anchor = f" @ex[{f.exchange_index}]:{f.exchange_id}" if f.exchange_index is not None else ""
        lines.append(f"[{c(sev_code, f.severity.label):>8}] {f.rule_id} {f.title}{anchor}")
        lines.append(f"           {f.detail}")
        if f.spec_ref:
            lines.append(f"           ref: {f.spec_ref}")
    lines.append("=" * 72)
    return "\n".join(lines)


def render_json(report: Report) -> str:
    return json.dumps(report.to_dict(), indent=2, ensure_ascii=False)
