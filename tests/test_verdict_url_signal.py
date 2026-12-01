"""Domain-name URLs are a medium "url" signal; IPs keep the strong "c2" signal."""
from __future__ import annotations

from llm_layer.types import Finding, FunctionInfo, FunctionSummary
from llm_layer.verdict import (apply_fail_closed, compute_verdict, is_critical_finding,
                               is_domain_url_finding)

DOC_URL = "Report bugs to: https://www.gnu.org/software/coreutils/"
CAPA = Finding(source="capa", kind="rule", value="enumerate files on Linux", confidence=0.9)


def _fn(offset: str = "0x1") -> FunctionInfo:
    return FunctionInfo(offset=offset, name="f" + offset, c_code="int f(){return 1;}")


def _benign(offset: str = "0x1") -> FunctionSummary:
    return FunctionSummary(offset=offset, summary="prints usage", suspicious=False)


def _floss(value: str, verified: bool = True) -> Finding:
    return Finding(source="floss", kind="string", value=value, verified=verified)


def test_doc_url_plus_capa_is_needs_review_with_explicit_reasons():
    result = compute_verdict([_fn()], [_floss(DOC_URL), CAPA], {"0x1": _benign()})
    counts = result["counts"]
    assert result["verdict"] == "needs_review"
    assert counts["signals"] == ["capa", "url"]
    assert counts["url_like"] == 1
    assert counts["url_dependent"] is True
    text = " | ".join(result["reasons"])
    assert "domain URL finding(s) counted as medium evidence" in text
    assert "URL-dependent" in text
    assert "only medium signal(s): capa, url" in text
    assert result["critical_findings"][0]["tier"] == "url"


def test_ip_host_url_plus_capa_stays_malicious():
    result = compute_verdict([_fn()], [_floss("http://198.51.100.7/gate.php"), CAPA],
                             {"0x1": _benign()})
    assert result["verdict"] == "malicious"
    assert "c2" in result["counts"]["signals"]
    assert result["counts"]["url_like"] == 0
    assert result["critical_findings"][0]["tier"] == "c2_like"


def test_raw_ip_plus_capa_stays_malicious():
    result = compute_verdict([_fn()], [_floss("connect 198.51.100.7:4444"), CAPA],
                             {"0x1": _benign()})
    assert result["verdict"] == "malicious"
    assert result["counts"]["signals"] == ["c2", "capa"]


def test_mixed_domain_and_ip_finding_is_strong_c2():
    f = _floss("https://evil.example.net/a 198.51.100.7")
    assert is_domain_url_finding(f) is False
    result = compute_verdict([_fn()], [f, CAPA], {"0x1": _benign()})
    assert result["verdict"] == "malicious"


def test_domain_url_plus_llm_suspicious_stays_malicious():
    summaries = {"0x1": FunctionSummary(offset="0x1", summary="beacons to C2", suspicious=True)}
    result = compute_verdict([_fn()], [_floss("https://update-cdn.example.net/x")], summaries)
    assert result["verdict"] == "malicious"
    assert result["counts"]["signals"] == ["llm", "url"]
    assert result["counts"]["url_dependent"] is False
    assert not any("URL-dependent" in r for r in result["reasons"])


def test_domain_url_alone_is_needs_review_and_still_critical():
    f = _floss(DOC_URL)
    assert is_critical_finding(f) is True
    result = compute_verdict([_fn()], [f], {"0x1": _benign()})
    assert result["verdict"] == "needs_review"
    assert result["counts"]["signals"] == ["url"]
    assert result["counts"]["url_dependent"] is False


def test_domain_url_still_fails_closed_over_benign_llm():
    summary = apply_fail_closed(_benign(), _fn(), [_floss(DOC_URL)])
    assert summary.suspicious is None
    assert summary.fail_closed is True


def test_high_confidence_ioc_without_url_token_stays_strong():
    ioc = Finding(source="ioc", kind="mutex", value="Global\\xyz", confidence=0.9)
    result = compute_verdict([_fn()], [ioc, CAPA], {"0x1": _benign()})
    assert result["verdict"] == "malicious"
    assert "c2" in result["counts"]["signals"]


def test_unverified_domain_url_is_not_a_url_signal():
    result = compute_verdict([_fn()], [_floss(DOC_URL, verified=False), CAPA],
                             {"0x1": _benign()})
    assert result["verdict"] == "needs_review"
    assert "url" not in result["counts"]["signals"]
    assert result["counts"]["unverified_critical"] == 1


# --------------------------------------------------------------------------- #
# c2 (IP/IoC string) and url (domain URL) are one network-string class
# --------------------------------------------------------------------------- #
IP_STRING = "connect 198.51.100.7:4444"
EVIL_URL = "https://update-cdn.example.net/x"


def test_ip_string_plus_domain_url_is_one_class_and_only_needs_review():
    """Both are network strings from the file: together they are not two independent signals."""
    result = compute_verdict([_fn()], [_floss(IP_STRING), _floss(EVIL_URL)], {"0x1": _benign()})
    assert result["verdict"] == "needs_review"
    assert result["counts"]["signals"] == ["c2", "url"]
    assert result["counts"]["two_signal"] is False
    assert "single strong signal (c2); corroboration required" in " | ".join(result["reasons"])


def test_ip_string_plus_domain_url_plus_capa_is_malicious():
    result = compute_verdict([_fn()], [_floss(IP_STRING), _floss(EVIL_URL), CAPA],
                             {"0x1": _benign()})
    assert result["verdict"] == "malicious"
    assert result["counts"]["signals"] == ["c2", "capa", "url"]
    assert result["counts"]["two_signal"] is True


def test_domain_url_plus_llm_suspicious_is_two_classes_without_c2():
    """A domain URL corroborates an independent class (llm) even though it is never strong."""
    summaries = {"0x1": FunctionSummary(offset="0x1", summary="beacons to C2", suspicious=True)}
    result = compute_verdict([_fn()], [_floss(EVIL_URL)], summaries)
    assert result["verdict"] == "malicious"
    assert result["counts"]["signals"] == ["llm", "url"]
    assert "c2" not in result["counts"]["signals"]


def test_container_encrypted_blob_is_a_note_not_evidence():
    blob = Finding(source="container", kind="encrypted_payload",
                   value="degauss.ski (214005 bytes, entropy 7.98)", confidence=0.0)
    result = compute_verdict([_fn()], [blob, CAPA], {"0x1": _benign()})
    assert result["verdict"] == "needs_review"
    assert result["counts"]["signals"] == ["capa"]
    assert any("blob(s) inside the container" in r for r in result["reasons"])
    assert any("container payload" in a for a in result["next_actions"])
