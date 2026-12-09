"""Tests for export_functions.py (pure logic), ghidra_runner.run_ghidra and deep_inspection_node."""

from __future__ import annotations

import json
import os
import subprocess

import pytest

import export_functions as ef
import ghidra_runner
import nodes
from import_combos import combo_api_map
from state import AgentState, DecompiledFunction, Finding


def _node(fn):
    """Calls a node and drops its tool_metrics (measurement only, checked in test_tool_metrics)."""
    def call(state):
        out = fn(state)
        out.pop("tool_metrics", None)
        return out
    return call

COMBO = {"virtualalloc", "virtualallocex", "writeprocessmemory", "createremotethread", "createremotethreadex"}


def _rec(offset, priority=0, size=100, is_library=False, callees=()):
    return {
        "offset": offset,
        "priority": priority,
        "size": size,
        "is_library": is_library,
        "callees": list(callees),
    }


# --------------------------------------------------------------------------- #
# Can it be imported outside Ghidra?
# --------------------------------------------------------------------------- #
def test_module_is_importable_outside_ghidra_and_python3_clean() -> None:
    # main() must not have run (no currentProgram); otherwise the import would fail
    assert callable(ef.main)


# --------------------------------------------------------------------------- #
# compute_priority
# --------------------------------------------------------------------------- #
class TestComputePriority:
    def test_plain_function_is_zero(self) -> None:
        assert ef.compute_priority([], ["printf"], 100, False, set()) == 0

    def test_capa_hit(self) -> None:
        assert ef.compute_priority(["rule"], [], 100, False, set()) == 5

    def test_dangerous_api(self) -> None:
        assert ef.compute_priority([], ["CreateProcessW"], 100, False, set()) == 4

    def test_dangerous_api_counted_once(self) -> None:
        assert ef.compute_priority([], ["VirtualAlloc", "WinExec"], 100, False, set()) == 4

    def test_import_combo_api_adds_four(self) -> None:
        # VirtualAlloc is both in the dangerous list and in the combo: 4 + 4
        assert ef.compute_priority([], ["VirtualAlloc"], 100, False, COMBO) == 8

    def test_combo_ignored_when_no_active_combo(self) -> None:
        assert ef.compute_priority([], ["VirtualAlloc"], 100, False, set()) == 4

    def test_external_prefix_is_stripped(self) -> None:
        assert ef.compute_priority([], ["<EXTERNAL>::WriteProcessMemory"], 100, False, COMBO) == 8

    def test_all_bonuses_stack(self) -> None:
        assert ef.compute_priority(["r"], ["VirtualAlloc"], 100, False, COMBO) == 13

    def test_library_is_always_zero(self) -> None:
        assert ef.compute_priority(["r"], ["VirtualAlloc"], 100, True, COMBO) == 0

    def test_large_function_penalty_never_negative(self) -> None:
        assert ef.compute_priority(["r"], [], 20000, False, set()) == 3
        assert ef.compute_priority([], [], 20000, False, set()) == 0


class TestActiveComboApis:
    def test_reads_import_combo_findings(self) -> None:
        findings = [
            {"source": "capa", "value": "Process Injection Combo"},  # wrong source
            {"source": "import_combo", "value": "Process Injection Combo"},
            {"source": "import_combo", "value": "Unknown"},
            "bad",
        ]
        assert ef.active_combo_apis(findings, combo_api_map()) == COMBO

    def test_no_findings(self) -> None:
        assert ef.active_combo_apis([], combo_api_map()) == set()


# --------------------------------------------------------------------------- #
# plan_export (Top-N, fallback, stubs)
# --------------------------------------------------------------------------- #
class TestPlanExport:
    def test_only_positive_priority_sorted_and_capped(self) -> None:
        records = [_rec(f"0x{i}", priority=1 + (i % 7)) for i in range(300)]
        records += [_rec("0xzero", priority=0)]
        chosen, _ = ef.plan_export(records)
        assert len(chosen) == ef.MAX_DECOMPILE == 100
        assert all(r["priority"] > 0 for r in chosen)
        prios = [r["priority"] for r in chosen]
        assert prios == sorted(prios, reverse=True)
        assert prios[0] == 7

    def test_tie_prefers_smaller_function(self) -> None:
        chosen, _ = ef.plan_export([_rec("0xa", 5, size=500), _rec("0xb", 5, size=50)])
        assert [r["offset"] for r in chosen] == ["0xb", "0xa"]

    def test_fallback_when_nothing_scored(self) -> None:
        records = [_rec(f"0x{i}", 0, size=10 + i) for i in range(50)]
        records.append(_rec("0xlib", 0, size=999, is_library=True))
        records.append(_rec("0xhuge", 0, size=50000))
        chosen, _ = ef.plan_export(records)
        assert len(chosen) == ef.FALLBACK_DECOMPILE
        offsets = {r["offset"] for r in chosen}
        assert "0xlib" not in offsets and "0xhuge" not in offsets
        assert chosen[0]["size"] == 59  # largest eligible function first

    def test_empty_program(self) -> None:
        assert ef.plan_export([]) == ([], [])

    def test_stubs_are_direct_internal_callees_only(self) -> None:
        records = [
            _rec("0x1", 5, callees=["0x2", "0xext", "0x1"]),
            _rec("0x2", 0, callees=["0x3"]),  # second level: not added
            _rec("0x3", 0),
            _rec("0x4", 0),  # unrelated
        ]
        chosen, stubs = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x1"]
        assert [r["offset"] for r in stubs] == ["0x2"]

    def test_stub_not_duplicated_when_already_chosen(self) -> None:
        records = [_rec("0x1", 5, callees=["0x2"]), _rec("0x2", 4)]
        chosen, stubs = ef.plan_export(records)
        assert len(chosen) == 2 and stubs == []

    def test_stub_cap(self) -> None:
        callees = [f"0xc{i}" for i in range(ef.MAX_STUBS + 50)]
        records = [_rec("0x1", 5, callees=callees)] + [_rec(c, 0) for c in callees]
        _, stubs = ef.plan_export(records)
        assert len(stubs) == ef.MAX_STUBS


class TestContextScore:
    def test_formula(self) -> None:
        record = _rec("0x1", size=100, callees=["0xa", "0xb"])
        record["string_refs"] = 3
        assert ef.context_score(record, 1) == 2 * 3 + 2 + (8 - 2)

    def test_string_refs_cap_and_callee_cap(self) -> None:
        record = _rec("0x1", callees=[f"0x{i}" for i in range(20)])
        record["string_refs"] = 50
        assert ef.context_score(record, None) == 2 * ef.MAX_CONTEXT_STRING_REFS + ef.MAX_CONTEXT_CALLEES

    def test_missing_string_refs_and_unreachable_depth(self) -> None:
        assert ef.context_score(_rec("0x1", callees=["0xa"]), None) == 1

    def test_deep_or_negative_depth_has_no_bonus(self) -> None:
        assert ef.context_score(_rec("0x1"), 4) == 0
        assert ef.context_score(_rec("0x1"), None) == 0


class TestEntryDepths:
    def test_bfs_from_entry_and_entry_name(self) -> None:
        records = [_rec("0xa", callees=["0xb"]), _rec("0xb", callees=["0xc"]),
                   _rec("0xc"), _rec("0xd")]
        records[0]["is_entry"] = True
        records[3]["name"] = "main"
        assert ef.entry_depths(records) == {"0xa": 0, "0xb": 1, "0xc": 2, "0xd": 0}

    def test_cycle_is_safe(self) -> None:
        records = [_rec("0xa", callees=["0xb"]), _rec("0xb", callees=["0xa", "0xc"]),
                   _rec("0xc", callees=["0xb"])]
        records[0]["name"] = "main"
        assert ef.entry_depths(records) == {"0xa": 0, "0xb": 1, "0xc": 2}

    def test_multiple_entries_keep_the_shortest_depth(self) -> None:
        records = [_rec("0xa", callees=["0xb"]), _rec("0xb", callees=["0xc"]),
                   _rec("0xc"), _rec("0xd", callees=["0xc"])]
        records[0]["is_entry"] = True
        records[3]["is_entry"] = True
        assert ef.entry_depths(records)["0xc"] == 1

    def test_no_entry_returns_empty(self) -> None:
        assert ef.entry_depths([_rec("0xa", callees=["0xb"]), _rec("0xb")]) == {}


class TestPlanExportFillsFreeSlots:
    def test_all_mode_adds_eligible_priority_zero_functions(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "all")
        records = [
            _rec("0x1", priority=5, size=100),
            _rec("0x2", priority=0, size=31),       # too small
            _rec("0x3", priority=0, size=32),       # eligible
            _rec("0x4", priority=0, size=100),      # eligible
            _rec("0x5", priority=0, size=ef.LARGE_FUNCTION_BYTES),  # eligible
            _rec("0x6", priority=0, size=ef.LARGE_FUNCTION_BYTES + 1),  # too large
            _rec("0x7", priority=0, size=100, is_library=True),  # library
        ]
        chosen, _ = ef.plan_export(records)
        assert {r["offset"] for r in chosen} == {"0x1", "0x3", "0x4", "0x5"}

    def test_top_mode_does_not_fill(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "top")
        records = [_rec("0x1", priority=5), _rec("0x2", size=100), _rec("0x3", size=200)]
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x1"]

    def test_scored_functions_are_never_displaced(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 1)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 2)
        records = [_rec("0x1", priority=5), _rec("0x2", priority=4),
                   _rec("0x3", size=999)]
        records[2]["string_refs"] = 8
        chosen, _ = ef.plan_export(records)
        assert {r["offset"] for r in chosen} == {"0x1", "0x2"}

    def test_nothing_scored_auto_uses_context_ranking(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 1)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 1)
        records = [_rec("0x1", size=100), _rec("0x2", size=100)]
        records[1]["string_refs"] = 4
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x2"]

    def test_entry_depth_breaks_the_tie(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 1)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 2)
        entry = _rec("0xe", size=100, callees=["0x2"])
        entry["is_entry"] = True
        records = [entry, _rec("0x2", size=100), _rec("0x3", size=100)]
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0xe", "0x2"]

    def test_context_score_order_uses_size_then_offset(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 1)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 2)
        records = [_rec("0x2", size=100), _rec("0x1", size=100), _rec("0x3", size=300)]
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x3", "0x1"]


class TestFillStringRefs:
    def _record(self, offset, priority=0, is_library=False):
        record = _rec(offset, priority=priority, is_library=is_library)
        record["_func"] = object()
        return record

    def test_sets_string_refs_for_priority_zero_candidates(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "all")
        monkeypatch.setattr(ef, "count_string_refs", lambda func, cap=8: 4)
        records = [self._record("0x1", priority=5), self._record("0x2"),
                   self._record("0x3", is_library=True), self._record("0x4", priority=3)]
        ef.fill_string_refs(records)
        assert records[0].get("string_refs") is None
        assert records[1]["string_refs"] == 4
        assert records[2].get("string_refs") is None
        assert records[3].get("string_refs") is None

    def test_top_mode_and_full_selection_skip_the_scan(self, monkeypatch) -> None:
        calls = []
        monkeypatch.setattr(ef, "count_string_refs", lambda func, cap=8: calls.append(1) or 1)
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "top")
        ef.fill_string_refs([self._record("0x1")])
        assert calls == []
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "all")
        ef.fill_string_refs([self._record("0x1", priority=1)])
        assert calls == []

    def test_cap(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "all")
        monkeypatch.setattr(ef, "MAX_STRING_REF_FUNCTIONS", 2)
        monkeypatch.setattr(ef, "count_string_refs", lambda func, cap=8: 1)
        records = [self._record(f"0x{i}") for i in range(3)]
        ef.fill_string_refs(records)
        assert [bool(r.get("string_refs")) for r in records] == [True, True, False]


class TestProgramFunctionsMeta:
    def test_write_meta_counts_non_library_records(self, tmp_path) -> None:
        path = str(tmp_path / "out.json")
        ef.write_program_functions_meta(path, [_rec("0x1"), _rec("0x2", is_library=True)])
        assert json.loads((tmp_path / "out.json.meta.json").read_text(encoding="utf-8")) == {
            "program_functions": 1
        }

    def test_write_meta_never_raises(self, tmp_path) -> None:
        # A directory cannot be opened as a file; the export must continue.
        ef.write_program_functions_meta(str(tmp_path), [_rec("0x1")])


class TestReadInput:
    def test_valid(self, tmp_path) -> None:
        path = tmp_path / "in.json"
        path.write_text(json.dumps({"hints": [{"offset": "0x1"}], "findings": [{"a": 1}],
                                    "combo_apis": {"x": ["y"]},
                                    "decoded_hints": [{"value": "http://x", "function": 1}]}))
        assert ef.read_input(str(path)) == ([{"offset": "0x1"}], [{"a": 1}], {"x": ["y"]},
                                            [{"value": "http://x", "function": 1}])

    def test_wrong_types_fall_back(self, tmp_path) -> None:
        path = tmp_path / "in.json"
        path.write_text(json.dumps({"hints": "x", "findings": None, "combo_apis": []}))
        assert ef.read_input(str(path)) == ([], [], {}, [])

    def test_write_results_roundtrip(self, tmp_path) -> None:
        path = tmp_path / "out.json"
        ef.write_results(str(path), [{"c_code": "int f(){}"}])
        assert json.loads(path.read_text(encoding="utf-8")) == [{"c_code": "int f(){}"}]


# --------------------------------------------------------------------------- #
# ghidra_runner.run_ghidra
# --------------------------------------------------------------------------- #
class TestRunGhidra:
    def _patch(self, monkeypatch, fake_run):
        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: "analyzeHeadless")
        monkeypatch.setattr(ghidra_runner, "_run_process_group", fake_run)

    def test_writes_combined_input_and_parses_output(self, monkeypatch) -> None:
        seen = {}

        def fake_run(cmd, **kwargs):
            i = cmd.index("-postScript")
            assert cmd[i + 1] == "export_functions.py"
            input_path, out_path = cmd[i + 2], cmd[i + 3]
            assert os.path.basename(input_path) == "ghidra_input.json"
            seen["dir"] = os.path.dirname(input_path)
            seen["input"] = json.load(open(input_path, encoding="utf-8"))
            seen["timeout"] = kwargs["timeout"]
            seen["cmd"] = cmd
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump(
                    [
                        {"offset": "0x1", "name": "f", "priority": 9, "c_code": "int f(){}", "xrefs": ["0x5"],
                         "decompile_warnings": ["w"], "callees": ["0x2"], "size": 10, "is_library": False},
                        {"bad": True},  # no offset -> skipped
                    ],
                    fh,
                )
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        self._patch(monkeypatch, fake_run)
        hints = [{"offset": "0x401000", "rule": "r"}]
        findings = [Finding(source="import_combo", kind="behavior", value="Process Injection Combo")]

        out = ghidra_runner.run_ghidra("sample.exe", hints, findings)

        assert [f.offset for f in out] == ["0x1"]
        assert out[0].xrefs == ["0x5"] and out[0].decompile_warnings == ["w"]
        assert seen["timeout"] == 600
        assert seen["input"]["hints"] == hints
        assert seen["input"]["findings"][0]["source"] == "import_combo"
        assert "process injection combo" in {k.lower() for k in seen["input"]["combo_apis"]}
        assert seen["cmd"][seen["cmd"].index("-import") + 1] == "sample.exe"
        assert "-deleteProject" in seen["cmd"]
        assert not os.path.exists(seen["dir"])  # temp directory cleaned up

    def test_adds_valid_program_functions_meta_to_stats(self, monkeypatch) -> None:
        def fake_run(cmd, **kwargs):
            out_path = cmd[cmd.index("-postScript") + 3]
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump([], fh)
            with open(out_path + ".meta.json", "w", encoding="utf-8") as fh:
                json.dump({"program_functions": 42}, fh)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        self._patch(monkeypatch, fake_run)
        stats: dict = {}
        assert ghidra_runner.run_ghidra("s.exe", [], stats=stats) == []
        assert stats == {"program_functions": 42}

        stats = {"program_functions": 5}
        ghidra_runner.run_ghidra("s.exe", [], stats=stats)
        assert stats == {"program_functions": 47}

    @pytest.mark.parametrize("meta", [None, "{not json", {"program_functions": "x"},
                                      {"program_functions": True}, {}])
    def test_missing_or_invalid_meta_leaves_stats_unchanged(self, monkeypatch, meta) -> None:
        def fake_run(cmd, **kwargs):
            out_path = cmd[cmd.index("-postScript") + 3]
            with open(out_path, "w", encoding="utf-8") as fh:
                json.dump([], fh)
            if meta is not None:
                with open(out_path + ".meta.json", "w", encoding="utf-8") as fh:
                    fh.write(meta if isinstance(meta, str) else json.dumps(meta))
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        self._patch(monkeypatch, fake_run)
        stats = {"program_functions": 7}
        ghidra_runner.run_ghidra("s.exe", [], stats=stats)
        assert stats == {"program_functions": 7}

    def test_runs_even_with_empty_hints_and_findings(self, monkeypatch) -> None:
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="x")

        self._patch(monkeypatch, fake_run)
        assert ghidra_runner.run_ghidra("s.exe", []) == []
        assert len(calls) == 1  # Ghidra is still called

    def test_accepts_dict_findings(self, monkeypatch) -> None:
        captured = {}

        def fake_run(cmd, **kwargs):
            captured["input"] = json.load(open(cmd[cmd.index("-postScript") + 2], encoding="utf-8"))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")

        self._patch(monkeypatch, fake_run)
        ghidra_runner.run_ghidra("s", [], [{"source": "x", "value": "y"}])
        assert captured["input"]["findings"] == [{"source": "x", "value": "y"}]

    @pytest.mark.parametrize("exc", [subprocess.TimeoutExpired("a", 600), FileNotFoundError("x"), RuntimeError("y")])
    def test_errors_return_empty_and_clean_up(self, monkeypatch, exc: Exception) -> None:
        def fake_run(cmd, **kwargs):
            raise exc

        self._patch(monkeypatch, fake_run)
        assert ghidra_runner.run_ghidra("s", []) == []

    def test_tool_missing(self, monkeypatch) -> None:
        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: None)
        assert ghidra_runner.run_ghidra("s", []) == []


class TestDeepInspectionNode:
    def test_passes_hints_and_findings(self, monkeypatch) -> None:
        captured = {}

        def fake_run_ghidra(path, hints, findings=None, decoded_hints=None, errors=None, stats=None):
            captured.update(path=path, hints=hints, findings=findings,
                            decoded_hints=decoded_hints)
            return [DecompiledFunction(offset="0x1", c_code="x")]

        monkeypatch.setattr(nodes, "run_ghidra", fake_run_ghidra)
        finding = Finding(source="import_combo", kind="behavior", value="Process Injection Combo")
        state = AgentState(
            file_path="a.exe", route_flag="native", ghidra_hints=[{"offset": "0x1", "rule": "r"}], findings=[finding]
        )

        out = _node(nodes.deep_inspection_node)(state)

        assert captured == {"path": "a.exe", "hints": state.ghidra_hints,
                            "findings": [finding], "decoded_hints": []}
        assert [f.offset for f in out["source_code"]] == ["0x1"]

    def test_empty_result_is_passed_through(self, monkeypatch) -> None:
        monkeypatch.setattr(nodes, "run_ghidra", lambda *a, **k: [])
        assert _node(nodes.deep_inspection_node)(AgentState(file_path="x", route_flag="native")) == {"source_code": []}

    def test_returns_program_functions_only_when_positive(self, monkeypatch) -> None:
        def fake_run_ghidra(path, hints, findings=None, decoded_hints=None, errors=None, stats=None):
            stats["program_functions"] = 37
            return []

        monkeypatch.setattr(nodes, "run_ghidra", fake_run_ghidra)
        out = _node(nodes.deep_inspection_node)(AgentState(file_path="x", route_flag="native"))
        assert out == {"source_code": [], "program_functions": 37}


def test_agent_state_program_functions_defaults_to_zero() -> None:
    assert AgentState(file_path="x").program_functions == 0
    assert AgentState(file_path="x", program_functions=9).program_functions == 9


class TestDeepInspectionGuard:
    @staticmethod
    def _boom(monkeypatch):
        def boom(*a, **k):
            raise AssertionError("Ghidra must not run")

        monkeypatch.setattr(nodes, "run_ghidra", boom)

    def test_skips_when_source_code_present(self, monkeypatch) -> None:
        self._boom(monkeypatch)
        state = AgentState(
            file_path="x", route_flag="native", source_code=[DecompiledFunction(offset="", c_code="print(1)")]
        )
        assert _node(nodes.deep_inspection_node)(state) == {}

    # dotnet has its own branch (TestDeepInspectionDotnet in test_unpack_nodes.py)
    @pytest.mark.parametrize("route", ["python", "fast_track", None])
    def test_skips_when_route_not_native(self, monkeypatch, route) -> None:
        self._boom(monkeypatch)
        assert _node(nodes.deep_inspection_node)(AgentState(file_path="x", route_flag=route)) == {}


def test_linux_dangerous_apis_raise_priority():
    for api in ("socket", "connect", "send", "execve", "system", "dlsym", "ptrace", "mprotect"):
        assert ef.compute_priority([], [api], 100, False, set()) == 4


def test_propagate_priority_raises_direct_callee():
    records = [
        {"offset": "0x1", "priority": 5, "callees": ["0x2"], "is_library": False},
        {"offset": "0x2", "priority": 0, "callees": [], "is_library": False},
        {"offset": "0x3", "priority": 0, "callees": [], "is_library": True},
    ]
    ef.propagate_priority(records)
    assert records[1]["priority"] == 4
    assert records[2]["priority"] == 0


# --------------------------------------------------------------------------- #
# Step 5: addressless IoC string -> function mapping
# --------------------------------------------------------------------------- #
class TestCollectTargetIocs:
    def test_only_ioc_kinds_are_collected(self) -> None:
        findings = [
            {"source": "floss", "kind": "ip", "value": "10.0.0.1"},
            {"source": "floss", "kind": "url", "value": "http://evil.example/gate.php"},
            {"source": "x", "kind": "domain", "value": "evil.example"},
            {"source": "floss", "kind": "registry", "value": "HKLM\\Software\\Run"},
            {"source": "floss", "kind": "file", "value": "dropper.exe"},
            {"source": "x", "kind": "email", "value": "bad@evil.example"},
            {"source": "capa", "kind": "rule", "value": "encrypt data using AES"},  # not an IoC kind
            {"source": "import_combo", "kind": "behavior", "value": "Process Injection Combo"},
        ]
        assert ef.collect_target_iocs(findings) == {
            "10.0.0.1", "http://evil.example/gate.php", "evil.example",
            "HKLM\\Software\\Run", "dropper.exe", "bad@evil.example",
        }

    def test_ignores_garbage_short_and_non_dict(self) -> None:
        findings = ["x", None, {"kind": "ip"}, {"kind": "ip", "value": 5}, {"kind": "file", "value": "a.b"},
                    {"kind": "ip", "value": "  1.2.3.4  "}]
        assert ef.collect_target_iocs(findings) == {"1.2.3.4"}

    def test_cap(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "MAX_TARGET_IOCS", 3)
        findings = [{"kind": "file", "value": f"file{i}.exe"} for i in range(10)]
        assert len(ef.collect_target_iocs(findings)) == 3


class TestMatchIocs:
    INDEX = ef.build_ioc_index({"10.0.0.1", "http://Evil.example/gate.php", "evil.example"})

    def test_equal_and_contains(self) -> None:
        assert ef.match_iocs("10.0.0.1", self.INDEX) == ["10.0.0.1"]
        text = "GET http://evil.example/gate.php HTTP/1.1"
        assert sorted(ef.match_iocs(text, self.INDEX)) == ["evil.example", "http://Evil.example/gate.php"]

    def test_case_insensitive_returns_original_spelling(self) -> None:
        # matching is case-insensitive; the returned value keeps the original spelling from findings
        assert sorted(ef.match_iocs("HTTP://EVIL.EXAMPLE/GATE.PHP", self.INDEX)) == [
            "evil.example", "http://Evil.example/gate.php",
        ]

    def test_no_match_and_short_strings(self) -> None:
        assert ef.match_iocs("hello world", self.INDEX) == []
        assert ef.match_iocs("", self.INDEX) == []
        assert ef.match_iocs("a", self.INDEX) == []

    def test_reverse_containment_is_not_matched(self) -> None:
        # a short string in memory must not match even if it is part of an IoC
        assert ef.match_iocs("evil", self.INDEX) == []


class TestIocScoring:
    def test_ioc_bonus_is_three_and_applied_once(self) -> None:
        assert ef.compute_priority([], [], 100, False, set(), ["a", "b", "c"]) == 3
        assert ef.compute_priority([], [], 100, False, set(), []) == 0
        assert ef.compute_priority([], [], 100, False, set(), None) == 0

    def test_stacks_with_other_bonuses(self) -> None:
        assert ef.compute_priority(["r"], ["VirtualAlloc"], 100, False, COMBO, ["x"]) == 5 + 4 + 4 + 3

    def test_library_stays_zero(self) -> None:
        assert ef.compute_priority([], [], 100, True, set(), ["x"]) == 0

    def test_large_penalty_still_applies(self) -> None:
        assert ef.compute_priority([], [], 20000, False, set(), ["x"]) == 1

    def test_add_ioc_hits_dedupes_and_caps(self, monkeypatch) -> None:
        hits: dict = {}
        ef.add_ioc_hits(hits, "0x1", ["a", "b", "a"])
        ef.add_ioc_hits(hits, "0x1", ["b", "c"])
        assert hits == {"0x1": ["a", "b", "c"]}
        monkeypatch.setattr(ef, "MAX_IOCS_PER_FUNCTION", 2)
        ef.add_ioc_hits(hits, "0x2", ["a", "b", "c"])
        assert hits["0x2"] == ["a", "b"]


# --- small fake objects that mimic the Ghidra API ---------------------------------------------
class _Addr:
    def __init__(self, offset, memory=True):
        self.offset, self.memory = offset, memory

    def getOffset(self):
        return self.offset

    def isMemoryAddress(self):
        return self.memory

    def add(self, delta):
        return _Addr(self.offset + delta, self.memory)


class _Data:
    def __init__(self, offset, value):
        self.addr, self.value = _Addr(offset), value

    def getValue(self):
        return self.value

    def getDefaultValueRepresentation(self):
        return f'"{self.value}"'

    def getAddress(self):
        return self.addr


class _Ref:
    def __init__(self, source):
        self.source = source

    def getFromAddress(self):
        return self.source


class _Func:
    def __init__(self, entry, size=0x40, name=None, thunk=False, callees=(), callers=()):
        self.entry, self.size, self.name, self.thunk, self.callees = entry, size, name or f"FUN_{entry:x}", thunk, callees
        self.callers = list(callers)

    def getEntryPoint(self):
        return _Addr(self.entry)

    def contains(self, offset):
        return self.entry <= offset < self.entry + self.size

    def isExternal(self):
        return False

    def isThunk(self):
        return self.thunk

    def getName(self):
        return self.name

    def getBody(self):
        size = self.size
        return type("B", (), {"getNumAddresses": lambda s: size})()

    def getCalledFunctions(self, monitor):
        return list(self.callees)

    def getCallingFunctions(self, monitor):
        return list(self.callers)


class _Program:
    def __init__(self, strings, refs, functions):
        self.strings, self.refs, self.functions = strings, refs, functions

    def getReferenceManager(self):
        prog = self
        return type("RM", (), {"getReferencesTo": lambda s, addr: prog.refs.get(addr.getOffset(), [])})()

    def getImageBase(self):
        return _Addr(0x100000)

    def getFunctionManager(self):
        prog = self

        def containing(s, addr):
            return next((f for f in prog.functions if f.contains(addr.getOffset())), None)

        return type("FM", (), {
            "getFunctionContaining": containing,
            "getFunctions": lambda s, forward: list(prog.functions),
        })()


@pytest.fixture
def fake_ghidra(monkeypatch):
    import sys
    import types

    def install(program):
        monkeypatch.setattr(ef, "currentProgram", program, raising=False)
        errors: list[str] = []
        monkeypatch.setattr(ef, "printerr", errors.append, raising=False)

        iterator = type("DefinedDataIterator", (), {"definedStrings": staticmethod(lambda prog: list(prog.strings))})
        util = types.ModuleType("ghidra.program.util")
        util.DefinedDataIterator = iterator
        task = types.ModuleType("ghidra.util.task")
        task.TaskMonitor = type("TaskMonitor", (), {"DUMMY": object()})
        for name, mod in {
            "ghidra": types.ModuleType("ghidra"), "ghidra.program": types.ModuleType("ghidra.program"),
            "ghidra.program.util": util, "ghidra.util": types.ModuleType("ghidra.util"), "ghidra.util.task": task,
        }.items():
            monkeypatch.setitem(sys.modules, name, mod)
        return errors

    return install


class TestMapIocsToFunctions:
    def _program(self):
        f1, f2, f3 = _Func(0x401000), _Func(0x401100), _Func(0x401200)
        strings = [
            _Data(0x500000, "http://evil.example/gate.php"),
            _Data(0x500100, "10.0.0.1"),
            _Data(0x500200, "Hello, world"),               # not an IoC
            _Data(0x500300, "GET /a HTTP/1.1 Host: EVIL.EXAMPLE"),  # contains the IoC
        ]
        refs = {
            0x500000: [_Ref(_Addr(0x401010)), _Ref(_Addr(0x401110))],  # f1 and f2
            0x500100: [_Ref(_Addr(0x401120)), _Ref(_Addr(0x600000, memory=False))],  # f2 + non-memory
            0x500200: [_Ref(_Addr(0x401210))],                         # f3 but non-matching string
            0x500300: [_Ref(_Addr(0x700000))],                         # not inside any function
        }
        return _Program(strings, refs, [f1, f2, f3])

    def test_maps_string_references_to_containing_functions(self, fake_ghidra) -> None:
        errors = fake_ghidra(self._program())
        hits = ef.map_iocs_to_functions({"http://evil.example/gate.php", "10.0.0.1"})
        assert hits == {
            "0x401000": ["http://evil.example/gate.php"],
            "0x401100": ["http://evil.example/gate.php", "10.0.0.1"],
        }
        assert errors == []

    def test_containing_string_matches_and_non_function_reference_is_dropped(self, fake_ghidra) -> None:
        # "evil.example" appears both inside the URL string (f1 and f2 reference it) and in "...Host: EVIL.EXAMPLE";
        # the latter is referenced only from outside any function (0x700000) -> ignored.
        fake_ghidra(self._program())
        assert ef.map_iocs_to_functions({"evil.example"}) == {
            "0x401000": ["evil.example"],
            "0x401100": ["evil.example"],
        }

    def test_no_targets_returns_empty_without_scanning(self, fake_ghidra) -> None:
        fake_ghidra(None)  # touching currentProgram would raise AttributeError
        assert ef.map_iocs_to_functions(set()) == {}

    def test_string_error_is_skipped_not_fatal(self, fake_ghidra) -> None:
        prog = self._program()

        class Broken(_Data):
            def getValue(self):
                raise RuntimeError("corrupt string")

        prog.strings.insert(0, Broken(0x500400, "x"))
        errors = fake_ghidra(prog)
        hits = ef.map_iocs_to_functions({"10.0.0.1"})
        assert hits == {"0x401100": ["10.0.0.1"]}
        assert any("failed to process string" in e for e in errors)

    def test_total_failure_returns_partial_empty(self, fake_ghidra) -> None:
        errors = fake_ghidra(None)  # getReferenceManager call blows up
        assert ef.map_iocs_to_functions({"10.0.0.1"}) == {}
        assert any("IoC mapping failed" in e for e in errors)


class TestCountStringRefs:
    def _program(self):
        f1, f2 = _Func(0x401000, size=0x100), _Func(0x401100, size=0x100)
        strings = [
            _Data(0x500000, "first"),
            _Data(0x500100, "shared"),
            _Data(0x500200, "third"),
            _Data(0x500300, "outside"),
        ]
        refs = {
            0x500000: [_Ref(_Addr(0x401010))],
            0x500100: [_Ref(_Addr(0x401020)), _Ref(_Addr(0x401110))],
            0x500200: [_Ref(_Addr(0x401030)), _Ref(_Addr(0x401040))],  # duplicate target
            0x500300: [_Ref(_Addr(0x600000))],  # outside every function
        }
        return _Program(strings, refs, [f1, f2]), f1, f2

    def test_counts_distinct_strings_per_function(self, fake_ghidra) -> None:
        prog, f1, f2 = self._program()
        fake_ghidra(prog)
        assert ef.count_string_refs(f1) == 3
        assert ef.count_string_refs(f2) == 1

    def test_stops_at_cap(self, fake_ghidra) -> None:
        prog, f1, _ = self._program()
        fake_ghidra(prog)
        assert ef.count_string_refs(f1, cap=2) == 2
        assert ef.count_string_refs(f1, cap=0) == 0

    def test_any_exception_returns_zero(self, fake_ghidra) -> None:
        fake_ghidra(None)
        assert ef.count_string_refs(_Func(0x401000)) == 0

    def test_instruction_reference_path(self, fake_ghidra) -> None:
        class _Ins:
            def __init__(self, offset):
                self.offset = offset

            def getAddress(self):
                return _Addr(self.offset)

        class _OutRef:
            def __init__(self, target):
                self.target = target

            def getToAddress(self):
                return self.target

        class _Listing:
            def getInstructions(self, body, forward):
                return [_Ins(0x401010), _Ins(0x401020)]

            def getDefinedDataAt(self, addr):
                return object() if addr.getOffset() in (0x500000, 0x500100) else None

        refs = {
            0x401010: [_OutRef(_Addr(0x500000)), _OutRef(_Addr(0x500000))],
            0x401020: [_OutRef(_Addr(0x500100)), _OutRef(_Addr(0x500200))],
        }
        program = type("P", (), {
            "getReferenceManager": lambda self: type(
                "RM", (), {"getReferencesFrom": lambda s, addr: refs.get(addr.getOffset(), [])}
            )(),
            "getListing": lambda self: _Listing(),
        })()
        fake_ghidra(program)
        assert ef.count_string_refs(_Func(0x401000)) == 2


class TestCollectRecordsWithIocs:
    def test_records_get_iocs_and_bonus(self, fake_ghidra) -> None:
        f1, f2 = _Func(0x401000), _Func(0x401100)
        fake_ghidra(_Program([], {}, [f1, f2]))
        records = ef.collect_records({}, set(), {"0x401100": ["10.0.0.1"]})
        by_offset = {r["offset"]: r for r in records}
        assert by_offset["0x401000"]["iocs"] == [] and by_offset["0x401000"]["priority"] == 0
        assert by_offset["0x401100"]["iocs"] == ["10.0.0.1"] and by_offset["0x401100"]["priority"] == 3

    def test_ioc_function_becomes_a_decompile_candidate(self, fake_ghidra) -> None:
        f1, f2 = _Func(0x401000), _Func(0x401100)
        fake_ghidra(_Program([], {}, [f1, f2]))
        records = ef.collect_records({}, set(), {"0x401100": ["10.0.0.1"]})
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x401100"]

    def test_thunk_with_ioc_keeps_zero_priority(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], {}, [_Func(0x401000, thunk=True)]))
        (record,) = ef.collect_records({}, set(), {"0x401000": ["10.0.0.1"]})
        assert record["priority"] == 0

    def test_without_ioc_hits_behaves_as_before(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], {}, [_Func(0x401000)]))
        (record,) = ef.collect_records({}, set())
        assert record["iocs"] == [] and record["priority"] == 0


class TestIocsContract:
    def test_decompiled_function_accepts_iocs_from_script_output(self) -> None:
        fn = DecompiledFunction(**{"offset": "0x1", "iocs": ["10.0.0.1"], "c_code": "x"})
        assert fn.iocs == ["10.0.0.1"]
        assert DecompiledFunction(offset="0x1").iocs == []

    def test_run_ghidra_passes_ioc_findings_in_and_parses_iocs_out(self, monkeypatch) -> None:
        seen = {}

        def fake_run(cmd, **kwargs):
            i = cmd.index("-postScript")
            seen["input"] = json.load(open(cmd[i + 2], encoding="utf-8"))
            with open(cmd[i + 3], "w", encoding="utf-8") as fh:
                json.dump([{"offset": "0x1", "name": "f", "priority": 3, "c_code": "", "iocs": ["10.0.0.1"]}], fh)
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: "analyzeHeadless")
        monkeypatch.setattr(ghidra_runner, "_run_process_group", fake_run)
        findings = [Finding(source="floss", kind="ip", value="10.0.0.1")]

        decoded = [{"value": "10.0.0.1", "function": 0x401000}]
        result = ghidra_runner.run_ghidra("sample.exe", [], findings, decoded_hints=decoded)

        # the script must receive kind/value in the input JSON to collect IoCs
        assert {(f["kind"], f["value"]) for f in seen["input"]["findings"]} == {("ip", "10.0.0.1")}
        assert seen["input"]["decoded_hints"] == decoded
        assert ef.collect_target_iocs(seen["input"]["findings"]) == {"10.0.0.1"}
        assert [f.iocs for f in result] == [["10.0.0.1"]]


def test_compiler_stub_clone_is_not_dangerous():
    assert ef.compute_priority([], ["deregister_tm_clones"], 100, False, set()) == 0
    assert ef.compute_priority([], ["register_tm_clones"], 100, False, set()) == 0


def test_linux_exact_match_does_not_hit_substrings():
    assert ef.compute_priority([], ["clone"], 100, False, set()) == 4
    assert ef.compute_priority([], ["system"], 100, False, set()) == 4
    assert ef.compute_priority([], ["filesystem"], 100, False, set()) == 0


def test_main_is_always_chosen_even_with_scored_stubs():
    records = [_rec("0x1", 4), _rec("0x2", 4), _rec("0xm", 0)]
    records[2]["name"] = "main"
    chosen, _ = ef.plan_export(records)
    offsets = [r["offset"] for r in chosen]
    assert "0xm" in offsets
    assert offsets[0] == "0xm"


def test_entry_flag_is_chosen():
    records = [_rec("0x1", 4), _rec("0xe", 0)]
    records[1]["is_entry"] = True
    chosen, _ = ef.plan_export(records)
    assert "0xe" in [r["offset"] for r in chosen]


def test_ioc_offset_inside_defined_string(fake_ghidra):
    # Ghidra may keep a leading byte (e.g. "?http://..."); the code reference can
    # point at the URL start, one byte into the defined data.
    prog = _Program(
        [_Data(0x500000, "?http://evil.example/gate.php")],
        {0x500001: [_Ref(_Addr(0x401010))]},
        [_Func(0x401000)],
    )
    fake_ghidra(prog)
    assert ef.map_iocs_to_functions({"http://evil.example/gate.php"}) == {
        "0x401000": ["http://evil.example/gate.php"]
    }


def test_map_decoded_hints_to_function_and_caller(fake_ghidra, monkeypatch):
    caller = _Func(0x402000, size=0x100)
    decoder = _Func(0x401000, size=0x100, callers=[caller])
    fake_ghidra(_Program([], {}, [decoder, caller]))
    monkeypatch.setattr(ef, "toAddr", lambda h: _Addr(int(h, 16)), raising=False)
    hits = ef.map_decoded_hints_to_functions([{"value": "http://x", "function": 0x401010}])
    assert hits["0x401000"] == ["http://x"]
    assert hits["0x402000"] == ["http://x"]


def test_map_decoded_hints_rebases_floss_pie_address(fake_ghidra, monkeypatch):
    # FLOSS emulates PIE at 0x2000000; Ghidra loaded at 0x100000.
    fake_ghidra(_Program([], {}, [_Func(0x101000, size=0x1000)]))
    monkeypatch.setattr(ef, "toAddr", lambda h: _Addr(int(h, 16)), raising=False)
    hits = ef.map_decoded_hints_to_functions([{"value": "http://x", "function": 0x2001229}])
    assert hits == {"0x101000": ["http://x"]}


@pytest.mark.parametrize("entry, hint", [
    (0x140001000, "0x140001010"),  # 64-bit PE: above the Java int range
    (0x101000, "0x2001010"),       # PIE ELF: capa base 0x2000000, Ghidra base 0x100000
])
def test_capa_hints_map_to_functions(fake_ghidra, monkeypatch, entry, hint):
    func = _Func(entry, size=0x100)
    fake_ghidra(_Program([], {}, [func]))

    def to_addr(value):  # like JPype: a Python int becomes a 32-bit Java int
        if isinstance(value, int) and value > 0x7FFFFFFF:
            raise OverflowError("Cannot convert value to Java int")
        return _Addr(int(value, 16) if isinstance(value, str) else value)

    monkeypatch.setattr(ef, "toAddr", to_addr, raising=False)
    monkeypatch.setattr(
        ef, "getFunctionContaining",
        lambda addr: func if entry <= addr.getOffset() < entry + 0x100 else None, raising=False)
    assert ef.map_hints_to_functions([{"offset": hint, "rule": "r"}]) == {hex(entry): ["r"]}


# --------------------------------------------------------------------------- #
# is_library_heuristic: Ghidra flags, name prefixes, size < 16
# --------------------------------------------------------------------------- #
class _ExtFunc(_Func):
    def __init__(self, *a, external=False, **kw):
        super().__init__(*a, **kw)
        self.external = external

    def isExternal(self):
        return self.external


class TestIsLibraryHeuristic:
    def test_plain_user_function_is_not_library(self) -> None:
        assert ef.is_library_heuristic(_Func(0x401000, size=64, name="FUN_00401000"), 64) is False
        assert ef.is_library_heuristic(_Func(0x401000, size=64, name="decrypt_payload"), 64) is False

    def test_ghidra_flags(self) -> None:
        assert ef.is_library_heuristic(_Func(0x1, thunk=True), 64) is True
        assert ef.is_library_heuristic(_ExtFunc(0x1, external=True), 64) is True
        assert ef.library_reason(_Func(0x1, thunk=True), 64) == "thunk"
        assert ef.library_reason(_ExtFunc(0x1, external=True), 64) == "external"

    @pytest.mark.parametrize("name", [
        "__libc_start_main", "__libc_csu_init", "_ZN3FooC1Ev", "_Z3barv", "std::vector::push_back",
        "__cxa_atexit", "__cxa_finalize", "__gxx_personality_v0", "j_memcpy", "CRT_INIT",
        "golang.org/x/sys.Foo", "runtime.mallocgc", "runtime.morestack",
    ])
    def test_name_prefixes(self, name) -> None:
        assert ef.is_library_heuristic(_Func(0x1, name=name), 64) is True
        assert ef.library_reason(_Func(0x1, name=name), 64) == "prefix"

    @pytest.mark.parametrize("name", [
        "main", "FUN_00401000", "decrypt", "my_libc_wrapper", "xstd::y", "Z_func", "_z_lower",
        "jump_table", "crt_init", "Runtime.Foo", "mainruntime.x", "main.main",
    ])
    def test_similar_names_are_not_library(self, name) -> None:
        assert ef.is_library_heuristic(_Func(0x1, name=name), 64) is False

    @pytest.mark.parametrize("size, expected", [(0, True), (1, True), (15, True), (16, False), (17, False), (4096, False)])
    def test_size_threshold_is_16_bytes(self, size, expected) -> None:
        assert ef.MIN_FUNCTION_BYTES == 16
        assert ef.is_library_heuristic(_Func(0x1, name="FUN_1"), size) is expected

    def test_garbage_size_does_not_crash(self) -> None:
        assert ef.is_library_heuristic(_Func(0x1, name="FUN_1"), None) is False

    def test_broken_ghidra_object_does_not_crash(self) -> None:
        class Broken:
            def isThunk(self):
                raise RuntimeError("boom")

            def isExternal(self):
                raise RuntimeError("boom")

            def getName(self):
                raise RuntimeError("boom")

        assert ef.is_library_heuristic(Broken(), 64) is False
        assert ef.is_library_heuristic(Broken(), 4) is True  # the size rule still applies


class TestLibraryScoringAndExclusion:
    def test_collect_records_marks_library_with_zero_priority(self, fake_ghidra) -> None:
        funcs = [
            _Func(0x401000, size=64, name="FUN_user"),
            _Func(0x401100, size=64, name="__libc_csu_init"),
            _Func(0x401200, size=8, name="FUN_stub"),
            _Func(0x401300, size=64, name="FUN_thunk", thunk=True),
            _Func(0x401400, size=64, name="_ZN3FooC1Ev"),
        ]
        fake_ghidra(_Program([], {}, funcs))
        # even a library function that calls dangerous APIs (and could score points) must stay 0
        funcs[1].callees = [_Func(0x900000, name="VirtualAlloc")]
        records = {r["offset"]: r for r in ef.collect_records({"0x401100": ["capa rule"]}, set())}
        assert records["0x401000"]["is_library"] is False
        for off in ("0x401200", "0x401300", "0x401400"):
            assert records[off]["is_library"] is True and records[off]["priority"] == 0
        # function with capa evidence but marked "library" only by name prefix: exception (tested separately below)
        assert records["0x401100"]["is_library"] is False

    def test_library_functions_never_enter_top_n_or_fallback(self, fake_ghidra) -> None:
        funcs = [_Func(0x401000, size=64, name="FUN_user"),
                 _Func(0x401100, size=900, name="std::huge_inline"),
                 _Func(0x401200, size=4, name="FUN_stub")]
        fake_ghidra(_Program([], {}, funcs))
        records = ef.collect_records({}, set())
        chosen, stubs = ef.plan_export(records)
        offsets = [r["offset"] for r in chosen]
        assert "0x401100" not in offsets and "0x401200" not in offsets
        assert offsets == ["0x401000"]  # fallback selects only non-library functions

    def test_plan_export_forces_library_priority_to_zero(self) -> None:
        records = [_rec("0x1", priority=9, is_library=True), _rec("0x2", priority=3)]
        chosen, _ = ef.plan_export(records)
        assert [r["offset"] for r in chosen] == ["0x2"]
        assert records[0]["priority"] == 0

    def test_library_json_contract(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], {}, [_Func(0x401000, size=8, name="FUN_stub")]))
        (rec,) = ef.collect_records({}, set())
        assert rec["is_library"] is True and rec["priority"] == 0
        DecompiledFunction(**{k: v for k, v in rec.items() if k not in ("_func", "is_entry")})

    # -- evidence / entry exception (only for the name-prefix and size heuristics) ---------------
    def test_main_is_never_library_even_if_tiny(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], {}, [_Func(0x401000, size=11, name="main")]))
        (rec,) = ef.collect_records({}, set())
        assert rec["is_library"] is False
        chosen, _ = ef.plan_export([rec])
        assert [r["offset"] for r in chosen] == ["0x401000"]

    def test_iocs_or_capa_keep_name_or_size_heuristic_functions_analyzable(self, fake_ghidra) -> None:
        funcs = [_Func(0x401000, size=8, name="FUN_tiny"), _Func(0x401100, size=64, name="_Z7payloadv")]
        fake_ghidra(_Program([], {}, funcs))
        records = {r["offset"]: r for r in ef.collect_records(
            {"0x401100": ["connect to c2"]}, set(), {"0x401000": ["10.0.0.1"]})}
        assert records["0x401000"]["is_library"] is False and records["0x401000"]["priority"] == 3
        assert records["0x401100"]["is_library"] is False and records["0x401100"]["priority"] == 5

    def test_ghidra_thunk_flag_is_not_overridden_by_evidence(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], {}, [_Func(0x401000, size=64, name="FUN_t", thunk=True)]))
        (rec,) = ef.collect_records({"0x401000": ["rule"]}, set(), {"0x401000": ["10.0.0.1"]})
        assert rec["is_library"] is True and rec["priority"] == 0


class TestAutoDecompile:
    def test_auto_decompiles_all_under_cap(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 300)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 300)
        records = [_rec(f"0x{i}", priority=1) for i in range(170)]
        chosen, _ = ef.plan_export(records)
        assert len(chosen) == 170

    def test_auto_caps_large_programs(self, monkeypatch) -> None:
        monkeypatch.setattr(ef, "DECOMPILE_MODE", "auto")
        monkeypatch.setattr(ef, "AUTO_ALL_CAP", 300)
        monkeypatch.setattr(ef, "AUTO_TOP_N", 300)
        records = [_rec(f"0x{i}", priority=1) for i in range(301)]
        chosen, _ = ef.plan_export(records)
        assert len(chosen) == 300
