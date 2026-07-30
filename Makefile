# passport — stateless MCP (SEP-2575) auditor
# Pure standard library; the only dev dependency is pytest.

PYTHON ?= python

.PHONY: help venv test run audit-conformant audit-trojan rules clean

help:
	@echo "targets:"
	@echo "  make venv     - create .venv and install pytest"
	@echo "  make test     - run the test suite"
	@echo "  make run      - audit both bundled captures (conformant + trojan)"
	@echo "  make rules    - print the 34-rule catalog"
	@echo "  make clean    - remove caches and the venv"

venv:
	$(PYTHON) -m venv .venv
	.venv/bin/python -m pip install --upgrade pip
	.venv/bin/python -m pip install -e ".[test]"

test:
	$(PYTHON) -m pytest

run:
	$(PYTHON) main.py

audit-conformant:
	$(PYTHON) -m passport audit captures/conformant.json

audit-trojan:
	$(PYTHON) -m passport audit captures/trojan.json

rules:
	$(PYTHON) -m passport rules

clean:
	rm -rf .venv .pytest_cache **/__pycache__ *.report.json
