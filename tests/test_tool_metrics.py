"""Tool metrics (wall time, sampled peak memory), run manifest and LLM retry counters.

Measurement only: none of these values is evidence or reaches the verdict logic.
"""
from __future__ import annotations

import json
import sys

import pytest

import nodes
from analyzers import common
from llm_layer.client import LLMClient
from llm_layer.trace import Tracer
from llm_layer.types import FunctionInfo, FunctionSummary
from scripts import run_manifest
from state import AgentState, SampleInfo


# --------------------------------------------------------------------------- #
# measure / status
# --------------------------------------------------------------------------- #
def test_measure_appends_a_timed_record() -> None:
    sink: list[dict] = []
    with common.measure("capa", "app.exe", sink) as rec:
        rec["status"] = "error"
    [rec] = sink
    assert rec["tool"] == "capa" and rec["target"] == "app.exe"
    assert rec["status"] == "error" and rec["secs"] >= 0
    assert rec["peak_rss_mb"] is None and rec["subprocesses"] == 0


def test_measure_marks_an_exception_and_reraises() -> None:
    sink: list[dict] = []
    with pytest.raises(RuntimeError):
        with common.measure("ghidra", "main", sink):
            raise RuntimeError("boom")
    assert sink[0]["status"] == "exception"


@pytest.mark.parametrize("messages, status", [
    ([], "ok"),
    (["capa exited with code 1"], "error"),
    (["capa did not finish within 3600 seconds (timeout)"], "timeout"),
])
def test_status_from_errors(messages, status) -> None:
    assert common.status_from_errors(messages) == status


_HOLD = "import sys, time; b = bytearray(int(sys.argv[1]) * 1024 * 1024); time.sleep(1.5); print(len(b))"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="RSS sampling reads /proc")
def test_subprocess_peak_memory_is_sampled_inside_measure() -> None:
    sink: list[dict] = []
    with common.measure("tool", "main", sink):
        res = common.run_process_group([sys.executable, "-c", _HOLD, "120"], timeout=30)
    assert res.returncode == 0
    [rec] = sink
    assert rec["subprocesses"] == 1
    assert rec["peak_rss_mb"] is not None and rec["peak_rss_mb"] >= 100


def test_no_sampler_outside_measure(monkeypatch) -> None:
    started: list[int] = []
    monkeypatch.setattr(common._RssSampler, "start", lambda self: started.append(self.pgid))
    common.run_process_group([sys.executable, "-c", "print(1)"], timeout=30)
    assert started == []


# --------------------------------------------------------------------------- #
# Nodes record metrics and keep earlier ones
# --------------------------------------------------------------------------- #
def test_entry_node_records_die_yara_and_file_size(tmp_path, monkeypatch) -> None:
    path = tmp_path / "a.exe"
    path.write_bytes(b"MZ" + b"\x00" * 98)
    monkeypatch.setattr(nodes, "compute_sha256", lambda p: "ab" * 32)
    monkeypatch.setattr(nodes, "run_die", lambda p: {"file_type": "PE", "packer": "none"})

    def yara(p, errors=None):
        errors.append("yara: rules failed to compile")
        return []

    monkeypatch.setattr(nodes, "run_yara", yara)
    earlier = {"tool": "x", "target": "main", "secs": 1.0, "peak_rss_mb": None,
               "subprocesses": 0, "status": "ok"}
    out = nodes.entry_node(AgentState(file_path=str(path), tool_metrics=[earlier]))
    assert out["sample"].size_bytes == 100
    assert out["tool_metrics"][0] == earlier
    by_tool = {m["tool"]: m for m in out["tool_metrics"][1:]}
    assert set(by_tool) == {"die", "yara"}
    assert by_tool["die"]["status"] == "ok"
    assert by_tool["yara"]["status"] == "error"


def test_static_node_records_capa_error_and_floss(tmp_path, monkeypatch) -> None:
    path = tmp_path / "a.exe"
    path.write_bytes(b"MZ")
    monkeypatch.setattr(nodes, "run_floss_with_hints", lambda p: ([], []))
    monkeypatch.setattr(nodes, "run_capa",
                        lambda p: ({"error": "capa did not finish within 1 seconds (timeout)"}, []))
    out = nodes.static_feature_node(AgentState(file_path=str(path)))
    by_tool = {m["tool"]: m for m in out["tool_metrics"]}
    assert set(by_tool) == {"floss", "capa", "pe_static"}
    assert by_tool["capa"]["status"] == "timeout"


def test_deep_inspection_records_ghidra_status(monkeypatch) -> None:
    def ghidra(path, hints, findings, decoded_hints=None, errors=None, stats=None):
        errors.append("ghidra: exited with code 1")
        return []

    monkeypatch.setattr(nodes, "get_tool_profile", lambda: "full")
    monkeypatch.setattr(nodes, "run_ghidra", ghidra)
    out = nodes.deep_inspection_node(AgentState(file_path="x", route_flag="native"))
    [rec] = out["tool_metrics"]
    assert rec["tool"] == "ghidra" and rec["status"] == "error"


def test_tool_metrics_never_reach_findings(tmp_path, monkeypatch) -> None:
    path = tmp_path / "a.exe"
    path.write_bytes(b"MZ")
    monkeypatch.setattr(nodes, "run_floss_with_hints", lambda p: ([], []))
    monkeypatch.setattr(nodes, "run_capa", lambda p: ({}, []))
    out = nodes.static_feature_node(AgentState(file_path=str(path)))
    assert all(f.source not in ("tool_metrics", "metrics") for f in out["findings"])


def test_old_states_without_metrics_still_load() -> None:
    state = AgentState.model_validate({"file_path": "x", "sample": {"sha256": "ab"}})
    assert state.tool_metrics == [] and state.sample.size_bytes == 0
    assert SampleInfo().size_bytes == 0


# --------------------------------------------------------------------------- #
# LLM retry counters
# --------------------------------------------------------------------------- #
def test_client_counts_transport_retries(monkeypatch) -> None:
    import io
    import urllib.error

    import llm_layer.client as client_mod

    ok = {"choices": [{"message": {"content": "{}"}, "finish_reason": "stop"}],
          "usage": {"prompt_tokens": 1, "completion_tokens": 1}}
    outcomes = [urllib.error.HTTPError("u", 429, "e", {}, io.BytesIO(b"")), ok]

    class _Resp:
        def __init__(self, payload):
            self._d = json.dumps(payload).encode()

        def read(self):
            return self._d

        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return None

    def fake_urlopen(req, timeout=None):
        item = outcomes.pop(0)
        if isinstance(item, Exception):
            raise item
        return _Resp(item)

    monkeypatch.setattr(client_mod.urllib.request, "urlopen", fake_urlopen)
    c = LLMClient(provider="openai", model="m", base_url="http://x", json_mode_supported=True)
    c._sleep = lambda s: None
    assert c.http_retries == 0
    c.chat([{"role": "user", "content": "hi"}])
    assert c.http_retries == 1


def test_trace_records_json_attempts() -> None:
    tracer = Tracer()
    fn = FunctionInfo(offset="0x1", name="f", c_code="int f(){}")
    summary = FunctionSummary(offset="0x1", summary="s")
    tracer.analyzed(fn, {"attempts": 2, "json_ok": True}, None, summary, 0.1,
                    children=[], n_findings=0)
    assert tracer.functions[0]["attempts"] == 2


# --------------------------------------------------------------------------- #
# Run manifest
# --------------------------------------------------------------------------- #
def test_manifest_env_never_contains_secret_values() -> None:
    env = {
        "CROWBAR_LLM_API_KEY": "sk-should-not-appear",
        "CROWBAR_LLM_MODEL": "deepseek-v4.1-flash",
        "CROWBAR_SOME_TOKEN": "tok-should-not-appear",
        "CROWBAR_VM_PASSWORD": "pw-should-not-appear",
        "CAPA_RULES": "/rules",
        "HOME": "/home/user",
    }
    out = run_manifest.safe_env(env)
    assert out["settings"] == {"CROWBAR_LLM_MODEL": "deepseek-v4.1-flash", "CAPA_RULES": "/rules"}
    assert sorted(out["secrets_present"]) == [
        "CROWBAR_LLM_API_KEY", "CROWBAR_SOME_TOKEN", "CROWBAR_VM_PASSWORD"]
    assert "should-not-appear" not in json.dumps(out)


def test_manifest_is_written_and_has_no_secret(tmp_path, monkeypatch) -> None:
    monkeypatch.setenv("CROWBAR_LLM_API_KEY", "sk-secret-value")
    monkeypatch.setenv("CROWBAR_LLM_MODEL", "m1")
    rules = tmp_path / "rules"
    rules.mkdir()
    (rules / "a.yml").write_text("rule: a")
    monkeypatch.setenv("CAPA_RULES", str(rules))
    out = tmp_path / "m.json"
    assert run_manifest.main(["--out", str(out), "--note", "test"]) == 0
    text = out.read_text()
    assert "sk-secret-value" not in text
    data = json.loads(text)
    assert data["note"] == "test"
    assert data["llm"]["model"] == "m1"
    assert data["llm"]["temperature_default"] == 0.0
    assert data["rules"]["capa"]["files"] == 1 and data["rules"]["capa"]["sha256"]
    assert set(data["llm"]["prompt_sha256"]) == set(run_manifest.PROMPT_MODULES)
    assert data["git"]["commit"] is None or len(data["git"]["commit"]) == 40
    assert "CROWBAR_LLM_API_KEY" in data["env"]["secrets_present"]


def test_manifest_without_git_uses_the_given_commit(monkeypatch) -> None:
    monkeypatch.setattr(run_manifest, "_run", lambda cmd, cwd=None, require_ok=False: None)
    info = run_manifest.git_info("a" * 40)
    assert info["commit"] == "a" * 40 and info["commit_source"] == "given"
    assert info["dirty"] is None
    assert info["code"]["files"] > 0 and len(info["code"]["sha256"]) == 64


def test_version_line_skips_jvm_banner(monkeypatch) -> None:
    import subprocess as sp

    monkeypatch.setattr(run_manifest.shutil, "which", lambda name: "/usr/bin/" + name)
    monkeypatch.setattr(run_manifest.subprocess, "run", lambda *a, **k: sp.CompletedProcess(
        a, 0, "", "Picked up JAVA_TOOL_OPTIONS: -Xmx5g\nopenjdk version \"21\"\n"))
    assert run_manifest._run(["java", "-version"]) == 'openjdk version "21"'
