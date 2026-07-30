"""Scoring, report rendering, and CLI exit-code behaviour."""

from __future__ import annotations

import json

from passport.cli import main
from passport.report import grade_for, render_json, render_text, score_findings
from passport.rules import Finding, Severity


def _f(sev: Severity, rid="X01") -> Finding:
    return Finding(rid, "STATE", sev, "t", "d")


def test_score_weights():
    r = score_findings([_f(Severity.LOW), _f(Severity.MEDIUM)])
    assert r.score == 100 - 3 - 8


def test_score_floored_at_zero():
    r = score_findings([_f(Severity.CRITICAL) for _ in range(10)])
    assert r.score == 0


def test_grade_boundaries():
    assert grade_for(90) == "A"
    assert grade_for(89) == "B"
    assert grade_for(60) == "D"
    assert grade_for(59) == "F"


def test_gate_fails_on_high_even_with_ok_score():
    # One HIGH => score 80 (>=? no, min default 90) and worst>=HIGH => fail.
    r = score_findings([_f(Severity.HIGH)])
    assert r.passed is False


def test_gate_passes_on_low_only():
    r = score_findings([_f(Severity.LOW)])
    assert r.passed is True  # score 97, worst LOW < HIGH


def test_gate_custom_thresholds():
    r = score_findings([_f(Severity.MEDIUM)], min_score=80, fail_at=Severity.CRITICAL)
    assert r.passed is True


def test_render_text_shows_verdict():
    txt = render_text(score_findings([]))
    assert "PASS" in txt and "score: 100/100" in txt
    txt2 = render_text(score_findings([_f(Severity.CRITICAL)]))
    assert "FAIL" in txt2


def test_render_json_is_valid():
    payload = json.loads(render_json(score_findings([_f(Severity.MEDIUM)])))
    assert payload["counts"]["MEDIUM"] == 1
    assert payload["findings"][0]["rule_id"] == "X01"


def test_cli_audit_conformant_returns_0(conformant_path):
    assert main(["audit", str(conformant_path), "--no-color"]) == 0


def test_cli_audit_trojan_returns_1(trojan_path):
    assert main(["audit", str(trojan_path), "--no-color"]) == 1


def test_cli_audit_missing_returns_2():
    assert main(["audit", "no-such-file.json"]) == 2


def test_cli_audit_json_mode(trojan_path, capsys):
    rc = main(["audit", str(trojan_path), "--json"])
    out = capsys.readouterr().out
    payload = json.loads(out)
    assert rc == 1
    assert payload["grade"] == "F"
    assert payload["counts"]["CRITICAL"] == 3


def test_cli_rules_returns_0(capsys):
    rc = main(["rules"])
    assert rc == 0
    assert "34 rules" in capsys.readouterr().out


def test_cli_trojan_can_pass_with_loose_gate(trojan_path):
    # Relaxing the gate must still exit 1 here because of CRITICAL findings,
    # unless fail-at is raised above CRITICAL is impossible; use min-score 0 + fail CRITICAL.
    rc = main(["audit", str(trojan_path), "--min-score", "0", "--fail-at", "CRITICAL", "--no-color"])
    assert rc == 1  # still has CRITICALs
