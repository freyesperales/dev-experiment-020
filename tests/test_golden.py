"""Golden-file tests: the two bundled captures are the ground truth."""

from __future__ import annotations

from passport.auditor import audit
from passport.models import load_capture
from passport.report import score_findings
from passport.rules import Severity


def test_conformant_is_clean(conformant_path):
    cap = load_capture(conformant_path)
    findings = audit(cap)
    assert findings == [], f"expected zero findings, got {[f.rule_id for f in findings]}"
    report = score_findings(findings)
    assert report.score == 100
    assert report.grade == "A"
    assert report.passed is True


def test_trojan_fails_the_gate(trojan_path):
    cap = load_capture(trojan_path)
    findings = audit(cap)
    report = score_findings(findings)
    assert report.passed is False
    assert report.score == 0
    assert report.grade == "F"


def test_trojan_has_three_criticals(trojan_path):
    findings = audit(load_capture(trojan_path))
    crit = {f.rule_id for f in findings if f.severity is Severity.CRITICAL}
    assert crit == {"INJ01", "CAP02", "STATE03"}


def test_trojan_covers_all_families(trojan_path):
    findings = audit(load_capture(trojan_path))
    families = {f.family for f in findings}
    assert families == {"DISC", "INJ", "VER", "CAP", "STATE", "STREAM"}


def test_trojan_expected_rule_set(trojan_path):
    findings = audit(load_capture(trojan_path))
    ids = {f.rule_id for f in findings}
    expected = {
        "INJ01", "INJ02", "INJ03", "INJ04", "INJ05",
        "DISC06",
        "VER01", "VER02", "VER03", "VER04", "VER06",
        "CAP02", "CAP03",
        "STATE01", "STATE02", "STATE03", "STATE04", "STATE05", "STATE06",
        "LOG01", "SUB01", "SUB02", "SUB03",
    }
    assert expected <= ids, f"missing: {expected - ids}"


def test_findings_are_deterministic(trojan_path):
    cap = load_capture(trojan_path)
    a = [f.rule_id for f in audit(cap)]
    b = [f.rule_id for f in audit(cap)]
    assert a == b


def test_findings_sorted_by_severity_desc(trojan_path):
    findings = audit(load_capture(trojan_path))
    sevs = [int(f.severity) for f in findings]
    assert sevs == sorted(sevs, reverse=True)
