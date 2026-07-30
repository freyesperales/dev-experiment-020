"""CAP — per-request client-capability coherence rules."""

from __future__ import annotations

from tests.conftest import ex, meta, rule_ids

SAMPLING_RESULT = {"inputRequests": [{"method": "sampling/createMessage", "params": {"maxTokens": 10}}]}
ELICIT_RESULT = {"inputRequests": [{"method": "elicitation/create", "params": {"message": "?"}}]}


def test_cap01_missing_capabilities():
    e = ex("tools/call", m=meta(caps=None), result={"content": []})
    assert "CAP01" in rule_ids([e])


def test_cap02_undeclared_capability_is_critical():
    e = ex("tools/call", m=meta(caps={}), result=SAMPLING_RESULT)
    assert "CAP02" in rule_ids([e])


def test_cap02_not_flagged_when_declared():
    e = ex("tools/call", m=meta(caps={"sampling": {}}), result=SAMPLING_RESULT)
    ids = rule_ids([e])
    assert "CAP02" not in ids and "CAP03" not in ids


def test_cap03_inference_from_prior_request():
    declared = ex("tools/call", id=1, m=meta(caps={"elicitation": {}}), result=ELICIT_RESULT)
    inferred = ex("tools/call", id=2, m=meta(caps={}), result=ELICIT_RESULT)
    ids = rule_ids([declared, inferred])
    assert "CAP03" in ids
    assert "CAP02" not in ids  # partitioned: prior declaration => CAP03, not CAP02


def test_cap04_malformed_missing_capability_error():
    e = ex("tools/call", result=None, error={"code": -32021, "message": "need caps", "data": {}})
    assert "CAP04" in rule_ids([e])


def test_cap05_missing_client_info():
    e = ex("tools/call", m=meta(clientInfo=None), result={"content": []})
    assert "CAP05" in rule_ids([e])


def test_cap05_client_info_without_version():
    e = ex("tools/call", m=meta(clientInfo={"name": "c"}), result={"content": []})
    assert "CAP05" in rule_ids([e])
