"""Command-line interface for passport.

Usage::

    python -m passport audit CAPTURE.json [--json] [--min-score N] [--fail-at LEVEL] [--no-color]
    python -m passport rules

Exit codes:
    0  audit passed the CI gate
    1  audit failed the CI gate (score below threshold or a finding at/above --fail-at)
    2  usage / capture-loading error
"""

from __future__ import annotations

import argparse
import sys
from typing import Sequence

from passport.auditor import audit
from passport.models import CaptureError, load_capture
from passport.rules import RULES, Severity, FAMILIES
from passport.report import render_json, render_text, score_findings


def _severity_arg(value: str) -> Severity:
    try:
        return Severity[value.upper()]
    except KeyError:
        raise argparse.ArgumentTypeError(
            f"invalid severity {value!r}; choose from {', '.join(s.name for s in Severity)}"
        )


def _cmd_audit(args: argparse.Namespace) -> int:
    try:
        cap = load_capture(args.capture)
    except CaptureError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings = audit(cap)
    report = score_findings(
        findings, source=cap.source, min_score=args.min_score, fail_at=args.fail_at
    )
    if args.json:
        print(render_json(report))
    else:
        print(render_text(report, color=not args.no_color and sys.stdout.isatty()))
    return 0 if report.passed else 1


def _cmd_rules(args: argparse.Namespace) -> int:
    if args.json:
        import json

        print(
            json.dumps(
                [
                    {
                        "rule_id": r.rule_id,
                        "family": r.family,
                        "severity": r.severity.label,
                        "title": r.title,
                        "spec_ref": r.spec_ref,
                    }
                    for r in RULES
                ],
                indent=2,
            )
        )
        return 0
    print(f"passport rule catalog — {len(RULES)} rules across {len(FAMILIES)} families\n")
    current = None
    for r in RULES:
        if r.family != current:
            current = r.family
            print(f"\n== {r.family}: {FAMILIES[r.family]} ==")
        print(f"  {r.rule_id:<8} [{r.severity.label:<8}] {r.title}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="passport",
        description="Offline, LLM-free safety & conformance auditor for stateless MCP (SEP-2575).",
    )
    sub = p.add_subparsers(dest="command", required=True)

    a = sub.add_parser("audit", help="audit a capture file")
    a.add_argument("capture", help="path to a stateless-MCP session capture (JSON)")
    a.add_argument("--json", action="store_true", help="emit a machine-readable JSON report")
    a.add_argument("--min-score", type=int, default=90, help="minimum passing score (default 90)")
    a.add_argument(
        "--fail-at",
        type=_severity_arg,
        default=Severity.HIGH,
        help="fail the gate if any finding is at or above this severity (default HIGH)",
    )
    a.add_argument("--no-color", action="store_true", help="disable ANSI color")
    a.set_defaults(func=_cmd_audit)

    r = sub.add_parser("rules", help="list the rule catalog")
    r.add_argument("--json", action="store_true", help="emit the catalog as JSON")
    r.set_defaults(func=_cmd_rules)

    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":  # pragma: no cover
    raise SystemExit(main())
