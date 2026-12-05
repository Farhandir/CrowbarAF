"""False IPs and ordinary file I/O must not raise the verdict; real endpoints must keep doing so."""
from __future__ import annotations

import pytest

from llm_layer.types import Finding, FunctionInfo, FunctionSummary
from llm_layer.verdict import c2_like_tokens, compute_verdict, is_domain_url_finding


def _floss(value: str) -> Finding:
    return Finding(source="floss", kind="ip", value=value)


def _capa(value: str) -> Finding:
    return Finding(source="capa", kind="rule", value=value, confidence=1.0)


def _verdict(findings: list[Finding], **kwargs) -> dict:
    fn = FunctionInfo(offset="0x1", name="f", c_code="int f(){return 1;}")
    summary = FunctionSummary(offset="0x1", summary="adds numbers", suspicious=False)
    return compute_verdict([fn], findings, {"0x1": summary}, **kwargs)


@pytest.mark.parametrize("value", [
    "# 2001:db8:3:4::192.0.2.33", "http://198.51.100.7:8443/x", "203.0.113.9",
])
def test_documentation_addresses_are_not_tokens(value):
    assert c2_like_tokens(value) == []


@pytest.mark.parametrize("value", [
    "2.5.4.10", "2.5.29.17", "X25519:1.3.101.110",
    '"version": "1.14.4.1",', '"old-versions-compatibility": "[,2.2.185.7][,8.3.3]"',
])
def test_oid_and_version_numbers_are_weak_but_kept(value):
    assert c2_like_tokens(value)
    assert is_domain_url_finding(_floss(value))
    result = _verdict([_floss(value), _capa("inject thread")])
    assert result["verdict"] == "needs_review"
    assert "c2" not in result["counts"]["signals"]


@pytest.mark.parametrize("value", [
    "45.77.10.12", "2.5.4.10:443", "http://2.5.4.10/gate", "12.5.4.10",
    '"server": "45.77.10.12"', '"version": "45.77.10.12:443"',
    '"version": "45.77.10.12", "host": "45.77.10.12"', "[,45.77.10.12:80]",
])
def test_real_endpoints_stay_strong(value):
    assert not is_domain_url_finding(_floss(value))
    assert "c2" in _verdict([_floss(value)])["counts"]["signals"]


def test_plain_file_io_alone_does_not_force_review():
    result = _verdict([_capa("create or open file"), _capa("write file on Linux"),
                       _capa("C0051 - Read File (File System)")])
    assert result["verdict"] == "no_evidence"
    assert result["counts"]["signals"] == ["capa"]


def test_any_other_capability_still_forces_review():
    result = _verdict([_capa("create or open file"), _capa("delete file")])
    assert result["verdict"] == "needs_review"


def test_plain_file_io_does_not_hide_a_tool_failure():
    result = _verdict([_capa("create or open file")], tool_failures=["yara: failed"])
    assert result["verdict"] == "unknown"
