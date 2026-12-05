"""Whole-program purpose assessment and weak IP handling in the file verdict."""
import pytest

from llm_layer.purpose import MAX_FUNCTIONS, assess_purpose
from llm_layer.types import Finding, FunctionInfo, FunctionSummary
from llm_layer.verdict import compute_verdict

CAPA = Finding(source="capa", kind="rule", value="create process", address=None, confidence=1.0)
OK = {"llm": True, "assessment": "benign_tool", "unexplained": [], "dropped_unexplained": 0}


def _run(findings, purpose=None, suspicious=True, **kw):
    fn = FunctionInfo(offset="0x1", name="f", c_code="int f(){return 1;}")
    summary = FunctionSummary(offset="0x1", summary="spawns a process", suspicious=suspicious)
    return compute_verdict([fn], findings, {"0x1": summary}, purpose=purpose, **kw)


def _floss(value):
    return Finding(source="floss", kind="string", value=value, address=None, confidence=1.0)


def test_explained_llm_signal_is_review_not_malicious():
    assert _run([CAPA])["verdict"] == "malicious"
    result = _run([CAPA], OK)
    assert result["verdict"] == "needs_review"
    assert result["counts"]["llm_explained"] is True


def test_explained_llm_signal_alone_is_never_no_evidence():
    assert _run([], OK)["verdict"] == "needs_review"


@pytest.mark.parametrize("change", [
    {"llm": False}, {"assessment": "unclear"}, {"assessment": "malicious"},
    {"unexplained": [{"offset": "0x1", "behavior": "b", "why": "w"}]},
    {"dropped_unexplained": 1}, {"suspicious_omitted": 1},
])
def test_anything_less_than_a_full_explanation_keeps_llm_strong(change):
    assert _run([CAPA], {**OK, **change})["verdict"] == "malicious"


def test_purpose_cannot_override_yara_or_public_ip():
    yara = Finding(source="yara", kind="rule", value="Trojan_X", address=None, confidence=1.0)
    assert _run([yara], OK)["verdict"] == "malicious"
    assert _run([_floss("185.220.101.7")], OK)["verdict"] == "malicious"


@pytest.mark.parametrize("value", [
    "192.168.0.20", "http://10.1.2.33/x", '<path d="M2 9v3 0-1.5.75.75 0 0 1z"/>',
])
def test_weak_ip_is_medium_evidence(value):
    result = _run([_floss(value), CAPA], suspicious=False)
    assert result["verdict"] == "needs_review"
    assert "c2" not in result["counts"]["signals"]


@pytest.mark.parametrize("value", [
    "185.220.101.7", "0-185.220.101.7", '<path d="M2 9"/> 185.220.101.7',
    "192.168.0.20 185.220.101.7",
])
def test_public_ip_stays_strong(value):
    assert "c2" in _run([_floss(value)], suspicious=False)["counts"]["signals"]


def test_suspicious_functions_beyond_the_cap_are_reported():
    n = MAX_FUNCTIONS + 3
    fns = [FunctionInfo(offset=hex(i), name="f", c_code="x") for i in range(n)]
    sums = {f.offset: FunctionSummary(offset=f.offset, summary="s", suspicious=True) for f in fns}

    class Broken:
        def chat(self, *a, **k):
            raise RuntimeError("down")

    assert assess_purpose(fns, sums, [], Broken())["suspicious_omitted"] == 3


@pytest.mark.parametrize("answers, explained, calls", [
    ("yyy", True, 3), ("nnnnnnn", False, 7), ("nnynnyy", True, 7), ("nnnnnnyn", False, 8),
    ("xxxxxxx", False, 7),
])
def test_unstable_opinion_is_explained_and_failures_are_not(monkeypatch, answers, explained, calls):
    from llm_layer import purpose as mod
    from llm_layer.verdict import purpose_explains_behavior

    kinds = {"y": OK, "n": {**OK, "assessment": "malicious"}, "x": {**OK, "llm": False}}
    queue = [{**kinds[a], "prompt_tokens": 10, "completion_tokens": None} for a in answers]
    monkeypatch.setattr(mod, "assess_purpose", lambda *a, **k: queue.pop(0))
    result = mod.vote_purpose(votes=9)
    assert purpose_explains_behavior(result) is explained
    assert result["votes"]["total"] == calls and result["prompt_tokens"] == 10 * calls
    assert not queue


def test_pipeline_uses_the_purpose_vote():
    import json

    from llm_layer.nodes import run_reverser
    from llm_layer.client import LLMResult
    from state import AgentState

    class Client:
        def chat(self, messages, json_mode=True, temperature=0.0, max_tokens=None):
            if "WHOLE-PROGRAM" in messages[0]["content"]:
                return LLMResult(json.dumps({"purpose": "SSH client", "assessment": "benign_tool",
                                             "purpose_confidence": "high", "unexplained": [],
                                             "reason": "r"}))
            return LLMResult(json.dumps({"summary": "spawns a process", "suspicious": True,
                                         "confidence": "high", "behaviors": [], "claims": []}))

    state = AgentState.model_validate({
        "file_path": "x",
        "source_code": [{"offset": "0x1", "name": "f", "c_code": "int f(void){return run();}"}],
        "findings": [{"source": "capa", "kind": "rule", "value": "create process"}],
    })
    verdict = run_reverser(state, client=Client())["verdict"]
    assert verdict["verdict"] == "needs_review"
    assert verdict["purpose"]["votes"] == {"explained": 3, "total": 3}


def test_coverage_uses_the_real_program_size():
    fn = FunctionInfo(offset="0x1", name="f", c_code="int f(){return 1;}")
    summaries = {"0x1": FunctionSummary(offset="0x1", summary="adds numbers", suspicious=False)}
    assert compute_verdict([fn], [], summaries)["verdict"] == "no_evidence"
    result = compute_verdict([fn], [], summaries, program_functions=100)
    assert result["verdict"] == "unknown"
    assert result["coverage"]["total"] == 100 and result["coverage"]["ratio"] == 0.01


SENTENCE = "see section {} of the standard for the layout of this box and its fields"


def test_unused_ip_inside_a_sentence_is_medium_evidence():
    result = _run([_floss(SENTENCE.format("8.11.14.1")), CAPA], OK)
    assert result["verdict"] == "needs_review"
    assert result["counts"]["signals"] == ["capa", "llm", "url"]


@pytest.mark.parametrize("value", [
    "45.77.10.12", "connect 45.77.10.12", SENTENCE.format("45.77.10.12:443"),
    SENTENCE.format("http://45.77.10.12/x"),
])
def test_ip_that_can_be_an_endpoint_stays_strong(value):
    assert "c2" in _run([_floss(value), CAPA], OK)["counts"]["signals"]


def test_ip_in_a_sentence_used_by_code_stays_strong():
    text = SENTENCE.format("45.77.10.12")
    fn = FunctionInfo(offset="0x1", name="f", c_code=f'connect("{text}");')
    summary = FunctionSummary(offset="0x1", summary="connects", suspicious=True)
    result = compute_verdict([fn], [_floss(text), CAPA], {"0x1": summary}, purpose=OK)
    assert "c2" in result["counts"]["signals"]


def test_colon_after_an_oid_is_a_port_only_before_a_digit():
    assert "c2" not in _run([_floss('2.5.29.17 = "{text}"; %ws/2.5.29.18: %ws'), CAPA], OK)["counts"]["signals"]
    assert "c2" in _run([_floss("2.5.29.18:443"), CAPA], OK)["counts"]["signals"]
