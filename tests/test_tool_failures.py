"""Analysis-tool failures must be visible in state, verdict and report (fail-closed)."""
from __future__ import annotations

import sys
import types

import pytest

import ghidra_runner
import nodes
import report
from analyzers.triage import run_yara
from llm_layer.nodes import run_reverser
from llm_layer.types import Finding as LLMFinding
from llm_layer.types import FunctionInfo, FunctionSummary
from llm_layer.verdict import compute_verdict
from state import AgentState, Finding


# --------------------------------------------------------------------------- #
# YARA
# --------------------------------------------------------------------------- #
class TestRunYaraErrors:
    def test_configured_missing_dir_is_recorded(self, tmp_path) -> None:
        errors: list[str] = []
        assert run_yara("x.exe", str(tmp_path / "missing"), errors=errors) == []
        assert len(errors) == 1
        assert errors[0].startswith("yara: ")
        assert "rules directory not found" in errors[0]

    def test_configured_dir_without_rules_is_recorded(self, tmp_path, monkeypatch) -> None:
        # A fake module keeps the test independent of yara-python being installed (CI has none).
        monkeypatch.setitem(sys.modules, "yara", types.ModuleType("yara"))
        errors: list[str] = []
        assert run_yara("x.exe", str(tmp_path), errors=errors) == []
        assert len(errors) == 1
        assert errors[0].startswith("yara: ")
        assert "no .yar/.yara rule files" in errors[0]

    def test_compile_exception_is_recorded(self, tmp_path, monkeypatch) -> None:
        (tmp_path / "bad.yar").write_text("rule bad { condition: true }", encoding="utf-8")
        fake = types.ModuleType("yara")

        def failing_compile(**kwargs):
            raise ValueError("bad rule")

        fake.compile = failing_compile
        monkeypatch.setitem(sys.modules, "yara", fake)

        errors: list[str] = []
        assert run_yara("x.exe", str(tmp_path), errors=errors) == []
        assert len(errors) == 1
        assert errors[0] == "yara: ValueError: bad rule"

    def test_unconfigured_yara_is_not_an_error(self, monkeypatch) -> None:
        monkeypatch.delenv("CROWBAR_YARA_RULES", raising=False)
        errors: list[str] = []
        assert run_yara("x.exe", errors=errors) == []
        assert errors == []


# --------------------------------------------------------------------------- #
# Ghidra
# --------------------------------------------------------------------------- #
class TestRunGhidraErrors:
    def test_timeout_is_recorded(self, monkeypatch) -> None:
        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: "analyzeHeadless")

        def timeout(*args, **kwargs):
            raise ghidra_runner.subprocess.TimeoutExpired("ghidra", 600)

        monkeypatch.setattr(ghidra_runner, "_run_process_group", timeout)

        errors: list[str] = []
        assert ghidra_runner.run_ghidra("sample.exe", [], errors=errors) == []
        assert len(errors) == 1
        assert errors[0].startswith("ghidra: ")
        assert "timeout" in errors[0]

    def test_missing_analyze_headless_is_recorded(self, monkeypatch) -> None:
        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: None)
        errors: list[str] = []
        assert ghidra_runner.run_ghidra("sample.exe", [], errors=errors) == []
        assert errors and errors[0].startswith("ghidra: ")


# --------------------------------------------------------------------------- #
# Pipeline state
# --------------------------------------------------------------------------- #
def test_static_feature_node_records_capa_error(monkeypatch) -> None:
    monkeypatch.setattr(nodes, "run_floss_with_hints", lambda p: ([], []))
    monkeypatch.setattr(nodes, "run_capa", lambda p: ({"error": "capa exited with code -9"}, []))
    monkeypatch.setattr(nodes, "extract_imports", lambda p: [])
    monkeypatch.setattr(nodes, "section_entropy", lambda p: {})

    out = nodes.static_feature_node(AgentState(file_path="x"))

    assert "capa: capa exited with code -9" in out["tool_errors"]


def test_entry_node_records_yara_errors(tmp_path, monkeypatch) -> None:
    path = tmp_path / "a.exe"
    path.write_bytes(b"MZ")
    monkeypatch.setattr(nodes, "run_die", lambda p: {})

    def fake_yara(p, rules_dir="", errors=None):
        errors.append("yara: rules directory not found: /rules")
        return []

    monkeypatch.setattr(nodes, "run_yara", fake_yara)

    out = nodes.entry_node(AgentState(file_path=str(path)))

    assert out["tool_errors"] == ["yara: rules directory not found: /rules"]


def test_deep_inspection_records_ghidra_errors(monkeypatch) -> None:
    monkeypatch.delenv("CROWBAR_TOOL_PROFILE", raising=False)

    def fake_ghidra(*args, errors=None, **kwargs):
        errors.append("ghidra: Ghidra did not finish within 600 seconds (timeout)")
        return []

    monkeypatch.setattr(nodes, "run_ghidra", fake_ghidra)

    out = nodes.deep_inspection_node(AgentState(file_path="x", route_flag="native"))

    assert out["tool_errors"] == ["ghidra: Ghidra did not finish within 600 seconds (timeout)"]


# --------------------------------------------------------------------------- #
# Verdict
# --------------------------------------------------------------------------- #
def _analyzed_function() -> FunctionInfo:
    return FunctionInfo(offset="0x1", name="f", c_code="int f(){return 1;}")


def _benign_summary() -> FunctionSummary:
    return FunctionSummary(offset="0x1", summary="s", suspicious=False)


def test_run_reverser_surfaces_tool_errors_without_functions() -> None:
    failure = "ghidra: Ghidra did not finish within 600 seconds (timeout)"
    state = AgentState(
        file_path="x",
        findings=[Finding(source="capa", kind="behavior", value="encrypt data")],
        tool_errors=[failure],
    )

    verdict = run_reverser(state)["verdict"]
    assert verdict["tool_failures"] == [failure]
    assert any("tool failure(s)" in r for r in
               verdict["reasons"] + verdict["unknown_reasons"])


def test_run_reverser_reads_legacy_capa_error_from_capabilities() -> None:
    state = AgentState(file_path="x", capabilities={"error": "capa exited with code -9"})

    verdict = run_reverser(state)["verdict"]

    assert verdict["tool_failures"] == ["capa: capa exited with code -9"]


def test_compute_verdict_keeps_needs_review_and_adds_reason() -> None:
    verdict = compute_verdict(
        [_analyzed_function()],
        [LLMFinding(source="capa", kind="rule", value="encrypt data")],
        {"0x1": _benign_summary()},
        tool_failures=["yara: ValueError: bad rule"],
    )

    assert verdict["verdict"] == "needs_review"
    assert any(r.startswith("1 tool failure(s); their evidence is missing")
               for r in verdict["reasons"])


def test_compute_verdict_without_evidence_and_tool_failure_is_unknown() -> None:
    verdict = compute_verdict(
        [_analyzed_function()],
        [],
        {"0x1": _benign_summary()},
        tool_failures=["capa: capa exited with code -9"],
    )

    assert verdict["verdict"] == "unknown"
    assert verdict["tool_failures"] == ["capa: capa exited with code -9"]
    assert any("tool failure(s)" in r for r in verdict["unknown_reasons"])


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def _report_state(verdict: dict, functions: list[dict]) -> dict:
    return {
        "sample": {"sha256": "abc", "file_type": "PE", "arch": "x86-64",
                   "packer": "none", "route": "native"},
        "findings": [],
        "source_code": functions,
        "extracted_strings": [],
        "verdict": verdict,
    }


def test_tool_failure_is_first_in_review_first_markdown_and_html() -> None:
    failure = "ghidra: Ghidra did not finish within 600 seconds (timeout)"
    verdict = {
        "verdict": "needs_review",
        "reasons": ["1 medium-authority finding(s) (capa/import/IoC/script)"],
        "unknown_reasons": [],
        "next_actions": [],
        "counts": {"signals": ["capa"]},
        "tool_failures": [failure],
    }
    rep = report.build(_report_state(verdict, []))
    expected = (f"Tool failure: {failure} - evidence from this tool is missing; "
                "re-run it before trusting the verdict.")

    assert rep["analyst_summary"]["review_first"][0] == expected
    assert expected in report.render_markdown(rep)
    assert expected in report.render_html(rep)


def test_code_less_stubs_are_hidden_and_counted() -> None:
    verdict = {"verdict": "unknown", "reasons": [], "unknown_reasons": [],
               "next_actions": [], "tool_failures": []}
    functions = [
        {"offset": "0x1", "name": "real_function", "priority": 9, "size": 10,
         "c_code": "int f(){return 1;}"},
        {"offset": "0x2", "name": "stub_one", "priority": 8, "size": 4, "c_code": ""},
        {"offset": "0x3", "name": "stub_two", "priority": 7, "size": 4, "c_code": "   \n"},
        {"offset": "0x4", "name": "stub_three", "priority": 6, "size": 4},
    ]
    rep = report.build(_report_state(verdict, functions))
    ghidra = rep["tools"]["ghidra"]

    assert [f["offset"] for f in ghidra["prioritized"]] == ["0x1"]
    assert ghidra["hidden_stubs"] == 3

    md = report.render_markdown(rep)
    html = report.render_html(rep)
    assert "3 code-less import/thunk stub(s) hidden" in md
    assert "3 code-less import/thunk stub(s) hidden" in html
    assert "stub_one" not in md and "stub_one" not in html


def test_func_cap_is_applied_after_filtering_stubs() -> None:
    verdict = {"verdict": "unknown", "reasons": [], "unknown_reasons": [],
               "next_actions": [], "tool_failures": []}
    functions = [
        {"offset": f"0x{i:04x}", "name": f"f{i}", "priority": i, "size": 10,
         "c_code": "int f(){return 1;}"}
        for i in range(report.FUNC_CAP + 5)
    ]
    functions += [
        {"offset": "0x9000", "name": "stub", "priority": 99, "size": 4, "c_code": ""},
    ]

    ghidra = report.build(_report_state(verdict, functions))["tools"]["ghidra"]

    assert len(ghidra["prioritized"]) == report.FUNC_CAP
    assert ghidra["hidden_stubs"] == 1


# --------------------------------------------------------------------------- #
# Backward compatibility
# --------------------------------------------------------------------------- #
def test_agent_state_validates_without_tool_errors() -> None:
    state = AgentState.model_validate({"file_path": "x"})
    assert state.tool_errors == []


def test_capa_unsupported_architecture_has_a_short_message(monkeypatch):
    import subprocess

    from analyzers import capa_floss

    stderr = ("ERROR capa: Input file does not appear to target a supported  helpers.py:338\n"
              "         architecture.      \n")
    monkeypatch.setattr(capa_floss, "run_process_group",
                        lambda *a, **k: subprocess.CompletedProcess(a, 17, "", stderr))
    out, hints = capa_floss.run_capa("x")
    assert hints == []
    assert out["error"] == "capa does not support this architecture (x86/x86-64 only)"


def test_capa_runs_with_the_memory_limit(monkeypatch):
    import subprocess

    from analyzers import capa_floss

    seen: dict = {}

    def fake(cmd, **kwargs):
        seen.update(kwargs)
        return subprocess.CompletedProcess(cmd, 0, "{}", "")

    monkeypatch.setattr(capa_floss, "CAPA_MAX_MEMORY_MB", 8192)
    monkeypatch.setattr(capa_floss, "run_process_group", fake)
    capa_floss.run_capa("x")
    assert seen["max_memory_mb"] == 8192

    monkeypatch.setattr(capa_floss, "CAPA_MAX_MEMORY_MB", 0)
    capa_floss.run_capa("x")
    assert seen["max_memory_mb"] is None


@pytest.mark.parametrize("rc, stderr", [
    (1, "Traceback (most recent call last): ... MemoryError"),
    (-9, ""),
])
def test_capa_memory_failure_names_the_limit(monkeypatch, rc, stderr):
    import subprocess

    from analyzers import capa_floss

    monkeypatch.setattr(capa_floss, "CAPA_MAX_MEMORY_MB", 8192)
    monkeypatch.setattr(capa_floss, "run_process_group",
                        lambda *a, **k: subprocess.CompletedProcess(a, rc, "", stderr))
    out, hints = capa_floss.run_capa("x")
    assert hints == []
    assert "memory limit (8192 MB, CROWBAR_CAPA_MAX_MEMORY_MB)" in out["error"]
    assert f"exit code {rc}" in out["error"]


def test_capa_other_failure_keeps_the_generic_message(monkeypatch):
    import subprocess

    from analyzers import capa_floss

    monkeypatch.setattr(capa_floss, "CAPA_MAX_MEMORY_MB", 8192)
    monkeypatch.setattr(capa_floss, "run_process_group",
                        lambda *a, **k: subprocess.CompletedProcess(a, 1, "", "bad rules"))
    out, _ = capa_floss.run_capa("x")
    assert out["error"] == "capa exited with code 1: bad rules"
