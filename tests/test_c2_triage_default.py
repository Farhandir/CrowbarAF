"""Advisory C2 triage is opt-in: by default no client is created and no sample data leaves."""
from __future__ import annotations

import json
from types import SimpleNamespace

import pytest

from llm_layer.client import LLMResult
from llm_layer.nodes import _c2_triage_enabled, run_reverser
from llm_layer.types import Finding

COMBO = Finding(source="script", kind="combo", value="Download-Write-Execute", confidence=0.8)
URL = Finding(source="script", kind="url", value="http://198.18.100.7/p.js", confidence=0.7)


def _script_state():
    return SimpleNamespace(source_code=[], findings=[COMBO, URL],
                           sample=SimpleNamespace(route="script", packer="none"))


class _FakeClient:
    """Fake LLM client: answers the C2 triage prompt and records every call."""

    def __init__(self, label="plausible_c2"):
        self.label = label
        self.calls = 0

    def chat(self, messages, json_mode=True, temperature=0.0, max_tokens=None):
        self.calls += 1
        content = json.dumps({"candidates": [
            {"id": "c1", "label": self.label, "reason": "raw IP address"}]})
        return LLMResult(content=content, prompt_tokens=21, completion_tokens=7)


def test_triage_disabled_when_unset(monkeypatch):
    monkeypatch.delenv("CROWBAR_LLM_C2_TRIAGE", raising=False)
    assert _c2_triage_enabled() is False


@pytest.mark.parametrize("value", ["", "0", "false", "off", "no", "garbage"])
def test_triage_disabled_for_non_opt_in_values(monkeypatch, value):
    monkeypatch.setenv("CROWBAR_LLM_C2_TRIAGE", value)
    assert _c2_triage_enabled() is False


@pytest.mark.parametrize("value", ["1", "true", "TRUE", " yes ", "on"])
def test_triage_enabled_for_opt_in_values(monkeypatch, value):
    monkeypatch.setenv("CROWBAR_LLM_C2_TRIAGE", value)
    assert _c2_triage_enabled() is True


def test_default_run_creates_no_client_and_keeps_the_verdict(monkeypatch):
    import llm_layer.nodes as ln

    monkeypatch.delenv("CROWBAR_LLM_C2_TRIAGE", raising=False)
    created = []

    def boom():
        created.append(True)
        raise AssertionError("client must not be created")

    monkeypatch.setattr(ln, "from_env", boom)
    off = run_reverser(_script_state())
    review = off["verdict"]["c2_review"]
    assert created == []
    assert review["llm"] is False
    assert review["candidates"][0]["label"] == "unclear"
    assert review["candidates"][0]["reason"] == "not triaged (no LLM)"

    monkeypatch.setenv("CROWBAR_LLM_C2_TRIAGE", "1")
    fake = _FakeClient()
    monkeypatch.setattr(ln, "from_env", lambda: fake)
    on = run_reverser(_script_state())
    assert fake.calls == 1
    assert on["verdict"]["c2_review"]["llm"] is True
    base_on = {k: v for k, v in on["verdict"].items() if k != "c2_review"}
    base_off = {k: v for k, v in off["verdict"].items() if k != "c2_review"}
    assert base_on == base_off


def test_enabled_triage_is_one_advisory_call(monkeypatch):
    import llm_layer.nodes as ln

    monkeypatch.delenv("CROWBAR_LLM_C2_TRIAGE", raising=False)
    monkeypatch.setattr(ln, "from_env", lambda: (_ for _ in ()).throw(
        AssertionError("client must not be created")))
    disabled = run_reverser(_script_state())

    monkeypatch.setenv("CROWBAR_LLM_C2_TRIAGE", "1")
    fake = _FakeClient()
    monkeypatch.setattr(ln, "from_env", lambda: fake)
    enabled = run_reverser(_script_state())

    assert fake.calls == 1
    review = enabled["verdict"]["c2_review"]
    assert review["llm"] is True
    assert review["candidates"][0]["label"] == "plausible_c2"
    assert enabled["verdict"]["verdict"] == disabled["verdict"]["verdict"]
