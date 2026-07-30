#!/usr/bin/env python3
"""One-command entry point.

Runs the audit over both bundled captures (the conformant reference and the
trojaned example) so a fresh clone can see passport work end-to-end with::

    python main.py

For auditing your own capture, use the CLI directly::

    python -m passport audit path/to/capture.json
"""

from __future__ import annotations

import sys
from pathlib import Path

from passport.auditor import audit
from passport.models import load_capture
from passport.report import render_text, score_findings

CAPTURES = Path(__file__).parent / "captures"


def main() -> int:
    for name in ("conformant.json", "trojan.json"):
        cap = load_capture(CAPTURES / name)
        report = score_findings(audit(cap), source=str(CAPTURES / name))
        print(render_text(report))
        print()
    return 0


if __name__ == "__main__":
    sys.exit(main())
