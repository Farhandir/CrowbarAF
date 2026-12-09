"""Tests for ``container_node`` and the container parts of ``report.py`` (all tools are fakes).

No real 7z / YARA / FLOSS / capa / Ghidra call is made: the names imported by ``nodes`` are
monkeypatched, and extraction is simulated by writing small files into the temporary
directory the node passes to ``extract_container``.
"""

from __future__ import annotations

import hashlib
import os

import pytest

import nodes
import report
from analyzers.container import ContainerListing, Member
from graph import build_graph
from state import AgentState, DecompiledFunction, Finding


@pytest.fixture(autouse=True)
def _deep_profile(monkeypatch):
    """The node is skipped entirely for the core profile; default to deep in every test."""
    monkeypatch.setenv("CROWBAR_TOOL_PROFILE", "deep")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def _state(path, route: str = "native") -> AgentState:
    return AgentState(file_path=str(path), route_flag=route)


def _listing(archive_type: str = "nsis", entries: list[dict] | None = None) -> ContainerListing:
    entries = entries or [{"path": "app.exe", "size": 10, "folder": False, "encrypted": False}]
    return ContainerListing(archive_type, entries)


def _spec(
    name: str,
    data: bytes,
    kind: str,
    *,
    runtime: bool = False,
    entropy: float = 0.0,
    size: int | None = None,
) -> dict:
    return {
        "name": name,
        "data": data,
        "kind": kind,
        "runtime": runtime,
        "entropy": entropy,
        "size": len(data) if size is None else size,
    }


def _extractor(specs: list[dict], errors: list[str] | None = None, dest_calls: list[str] | None = None):
    """Fake ``extract_container``: writes ``specs`` into ``dest_dir`` and returns Members."""

    def fake_extract(file_path: str, dest_dir: str, listing: ContainerListing, notes=None):
        if dest_calls is not None:
            dest_calls.append(dest_dir)
        os.makedirs(dest_dir, exist_ok=True)
        members: list[Member] = []
        for spec in specs:
            path = os.path.join(dest_dir, spec["name"])
            parent = os.path.dirname(path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            with open(path, "wb") as fh:
                fh.write(spec["data"])
            members.append(Member(
                name=spec["name"],
                path=path,
                size=spec["size"],
                kind=spec["kind"],
                sha256=hashlib.sha256(spec["data"]).hexdigest(),
                entropy=spec["entropy"],
                runtime=spec["runtime"],
            ))
        return members, list(errors or [])

    return fake_extract


class FakeTools:
    """Recording fakes for the member tools imported by ``nodes``."""

    def __init__(self) -> None:
        self.yara_paths: list[str] = []
        self.floss_paths: list[str] = []
        self.capa_paths: list[str] = []
        self.ghidra_paths: list[str] = []
        self.yara_rule_prefix = "Rule_"
        self.floss_iocs = ["http://c2.example/payload"]
        self.capa_rules = ["inject code"]
        self.capa_hints = [{"offset": "0x401000", "rule": "inject code"}]
        self.capa_error = ""
        self.ghidra_error = ""
        self.ghidra_functions: list[DecompiledFunction] | None = None
        self.ghidra_program_functions = 0

    def yara(self, file_path: str, rules_dir: str = "", errors: list[str] | None = None):
        self.yara_paths.append(file_path)
        return [{"rule": f"{self.yara_rule_prefix}{os.path.basename(file_path)}"}]

    def floss(self, file_path: str):
        self.floss_paths.append(file_path)
        return list(self.floss_iocs), []

    def capa(self, file_path: str):
        self.capa_paths.append(file_path)
        if self.capa_error:
            return {"error": self.capa_error}, []
        return ({"matched_rules": list(self.capa_rules), "mitre_attack": [],
                 "malware_behavior": []}, list(self.capa_hints))

    def ghidra(self, file_path, hints, findings, decoded_hints=None, errors=None, stats=None):
        self.ghidra_paths.append(file_path)
        if self.ghidra_error and errors is not None:
            errors.append(self.ghidra_error)
        if stats is not None and self.ghidra_program_functions:
            stats["program_functions"] = (
                stats.get("program_functions", 0) + self.ghidra_program_functions
            )
        if self.ghidra_functions is not None:
            return list(self.ghidra_functions)
        return [DecompiledFunction(
            offset="0x1000",
            name="FUN_1000",
            callees=["0x2000", "not_an_offset"],
            xrefs=["0x3000"],
            c_code="int main(void) { return 0; }",
            priority=5,
        )]

    def install(self, monkeypatch, extractor) -> None:
        monkeypatch.setattr(nodes, "run_yara", self.yara)
        monkeypatch.setattr(nodes, "run_floss_with_hints", self.floss)
        monkeypatch.setattr(nodes, "run_capa", self.capa)
        monkeypatch.setattr(nodes, "run_ghidra", self.ghidra)
        # Real pefile parsing of the synthetic "MZ" files is unnecessary here.
        monkeypatch.setattr(nodes, "extract_imports", lambda file_path: [])
        monkeypatch.setattr(nodes, "extract_container", extractor)


def _findings_by_source(findings: list[Finding], source: str) -> list[Finding]:
    return [finding for finding in findings if finding.source == source]


# --------------------------------------------------------------------------- #
# Early returns
# --------------------------------------------------------------------------- #
def test_pe_resources_are_not_a_container(tmp_path, monkeypatch):
    path = tmp_path / "sample.exe"
    path.write_bytes(b"MZ")
    calls: list[str] = []

    def fake_list(file_path: str):
        calls.append(file_path)
        return _listing("pe")

    def forbidden(*args, **kwargs):
        raise AssertionError("extract_container must not run for a non-container")

    monkeypatch.setattr(nodes, "list_container", fake_list)
    monkeypatch.setattr(nodes, "extract_container", forbidden)

    assert nodes.container_node(_state(path)) == {}
    assert calls == [str(path)]


def test_core_profile_skips_container_analysis(tmp_path, monkeypatch):
    monkeypatch.setenv("CROWBAR_TOOL_PROFILE", "core")

    def forbidden(*args, **kwargs):
        raise AssertionError("no container tool may run in the core profile")

    monkeypatch.setattr(nodes, "list_container", forbidden)
    monkeypatch.setattr(nodes, "extract_container", forbidden)

    assert nodes.container_node(_state(tmp_path / "installer.exe")) == {}


@pytest.mark.parametrize("route", ["python", "dotnet", "script", "fast_track"])
def test_non_native_route_skips_container_analysis(tmp_path, monkeypatch, route):
    def forbidden(*args, **kwargs):
        raise AssertionError("no container tool may run for a non-native route")

    monkeypatch.setattr(nodes, "list_container", forbidden)
    monkeypatch.setattr(nodes, "extract_container", forbidden)

    assert nodes.container_node(_state(tmp_path / "sample", route)) == {}


# --------------------------------------------------------------------------- #
# Happy path: attribution, encrypted blob, report metadata, temp cleanup
# --------------------------------------------------------------------------- #
def test_container_members_are_analyzed_and_attributed(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    dest_calls: list[str] = []
    specs = [
        _spec("app.exe", b"MZ app", "pe", entropy=6.0),
        _spec("libs/vcruntime140.dll", b"MZ runtime", "pe", runtime=True, entropy=6.1),
        _spec("payload.bin", b"\x00" * 1024, "data", entropy=7.9, size=128 * 1024),
    ]
    tools.install(monkeypatch, _extractor(specs, dest_calls=dest_calls))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    # Temp directory is always removed, even though the members were on disk during analysis.
    assert dest_calls
    assert not os.path.exists(dest_calls[-1])

    # Functions carry the member name in offset/name and offset-like callees/xrefs.
    offsets = {fn.offset for fn in out["source_code"]}
    assert offsets == {"app.exe!0x1000", "libs/vcruntime140.dll!0x1000"}
    names = {fn.name for fn in out["source_code"]}
    assert names == {"app.exe!FUN_1000", "libs/vcruntime140.dll!FUN_1000"}
    for fn in out["source_code"]:
        member = fn.offset.split("!", 1)[0]
        assert fn.callees == [f"{member}!0x2000", "not_an_offset"]
        assert fn.xrefs == [f"{member}!0x3000"]

    # Every finding carries the member; capa addresses are prefixed like function offsets.
    assert out["findings"]
    assert all(finding.member for finding in out["findings"])
    capa_addresses = {(f.member, f.address) for f in _findings_by_source(out["findings"], "capa")}
    assert capa_addresses == {
        ("app.exe", "app.exe!0x401000"),
        ("libs/vcruntime140.dll", "libs/vcruntime140.dll!0x401000"),
    }
    # finding_id stays deterministic and consistent with the prefixed address (recomputed).
    for finding in out["findings"]:
        assert finding.finding_id
        assert finding.finding_id == nodes.compute_finding_id(finding)

    encrypted = [f for f in out["findings"] if f.kind == "encrypted_payload"]
    assert len(encrypted) == 1
    assert encrypted[0].source == "container"
    assert encrypted[0].member == "payload.bin"
    assert encrypted[0].confidence == 0.0
    assert "131072" in encrypted[0].value and "7.90" in encrypted[0].value

    members = {m["name"]: m for m in out["container_members"]}
    assert set(members) == {"app.exe", "libs/vcruntime140.dll", "payload.bin"}
    assert members["app.exe"]["analyzed"] is True
    assert members["app.exe"]["note"] == "analyzed: yara, floss, capa, ghidra"
    assert members["libs/vcruntime140.dll"]["analyzed"] is True
    assert members["payload.bin"]["analyzed"] is False
    assert members["payload.bin"]["note"] == "encrypted blob, not analyzable statically"
    assert all({"name", "size", "kind", "sha256", "entropy", "runtime",
                "analyzed", "note"} <= set(m) for m in members.values())

    # YARA runs on PE/ELF members, FLOSS/capa/Ghidra only on the selected ones.
    assert set(tools.yara_paths) == {
        os.path.join(dest_calls[-1], "app.exe"),
        os.path.join(dest_calls[-1], "libs", "vcruntime140.dll"),
    }
    assert len(tools.floss_paths) == 2
    assert len(tools.capa_paths) == 2
    assert len(tools.ghidra_paths) == 2


def test_container_adds_member_program_functions_to_existing_state(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    tools.floss_iocs = []
    tools.ghidra_program_functions = 7
    specs = [_spec("a.exe", b"MZ a", "pe"), _spec("b.exe", b"MZ b", "pe")]
    tools.install(monkeypatch, _extractor(specs))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())
    state = AgentState(file_path=str(path), route_flag="native", program_functions=100)

    out = nodes.container_node(state)

    assert out["program_functions"] == 100 + 7 * 2


def test_container_omits_program_functions_when_unknown(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    tools.install(monkeypatch, _extractor([_spec("a.exe", b"MZ a", "pe")]))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    assert "program_functions" not in out


def test_member_cap_limits_heavy_tools_but_not_yara(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    specs = [
        _spec(f"m{index}.exe", b"MZ member", "pe", entropy=6.0, size=100 + index)
        for index in range(6)
    ]
    tools.install(monkeypatch, _extractor(specs))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())
    monkeypatch.setattr(nodes, "CONTAINER_MAX_ANALYZED", 2)

    out = nodes.container_node(_state(path))

    assert len(tools.yara_paths) == 6  # every PE/ELF member
    assert len(tools.capa_paths) == 2
    assert len(tools.ghidra_paths) == 2
    analyzed = [m for m in out["container_members"] if m["analyzed"]]
    assert len(analyzed) == 2
    assert sum(1 for m in out["container_members"] if m["note"] == "yara only") == 4


# --------------------------------------------------------------------------- #
# Tool failures
# --------------------------------------------------------------------------- #
def test_capa_error_is_recorded_with_the_member_name(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    tools.floss_iocs = []
    tools.capa_error = "capa exploded"
    tools.install(monkeypatch, _extractor([_spec("app.exe", b"MZ app", "pe")]))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    assert "capa: app.exe: capa exploded" in out["tool_errors"]


def test_ghidra_error_is_recorded_with_the_member_name(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    tools.floss_iocs = []
    tools.ghidra_error = "ghidra: decompiler failed"
    tools.install(monkeypatch, _extractor([_spec("app.exe", b"MZ app", "pe")]))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    assert "ghidra: app.exe: decompiler failed" in out["tool_errors"]


def test_extraction_error_is_recorded(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    message = "container: 7-Zip extraction failed (missing tool, timeout or non-zero exit)"
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())
    monkeypatch.setattr(nodes, "extract_container", _extractor([], errors=[message]))

    out = nodes.container_node(_state(path))

    assert message in out["tool_errors"]
    assert out["container_members"] == []


def test_unexpected_exception_is_reported_and_never_raised(tmp_path, monkeypatch):
    def boom(file_path: str):
        raise RuntimeError("listing exploded")

    monkeypatch.setattr(nodes, "list_container", boom)

    out = nodes.container_node(_state(tmp_path / "installer.exe"))

    assert out["tool_errors"] == ["container: RuntimeError: listing exploded"]


# --------------------------------------------------------------------------- #
# Text IoC verification uses the member bytes
# --------------------------------------------------------------------------- #
def test_member_text_ioc_is_verified_against_the_member_file(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    # The container itself does NOT contain the URL: only the member does.
    path.write_bytes(b"MZ installer without the indicator")
    tools = FakeTools()
    tools.floss_iocs = ["http://c2.example/payload"]
    specs = [_spec("app.exe", b"MZ app http://c2.example/payload", "pe")]
    tools.install(monkeypatch, _extractor(specs))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    floss = _findings_by_source(out["findings"], "floss")
    assert floss
    assert all(finding.verified is True for finding in floss)


# --------------------------------------------------------------------------- #
# Graph wiring
# --------------------------------------------------------------------------- #
def test_container_node_is_wired_between_deep_inspection_and_ioc_extraction():
    graph = build_graph().get_graph()
    edges = {(edge.source, edge.target) for edge in graph.edges}
    assert ("deep_inspection_node", "container_node") in edges
    assert ("container_node", "ioc_extractor_node") in edges
    assert "container_node" in graph.nodes


# --------------------------------------------------------------------------- #
# Report
# --------------------------------------------------------------------------- #
def _report_state() -> dict:
    member_name = "http://evil.example/payload.exe"
    return {
        "sample": {"sha256": "abc", "file_type": "PE", "arch": "x86",
                   "packer": "none", "route": "native"},
        "findings": [
            {"source": "container", "kind": "encrypted_payload",
             "value": f"{member_name} (131072 bytes, entropy 7.90)",
             "member": member_name, "confidence": 0.0, "finding_id": "blob1"},
        ],
        "source_code": [],
        "extracted_strings": [],
        "container_members": [
            {"name": member_name, "size": 131072, "kind": "data",
             "sha256": "a" * 64, "entropy": 7.9, "runtime": False,
             "analyzed": False, "note": "encrypted blob, not analyzable statically"},
            {"name": "app.exe", "size": 1000, "kind": "pe",
             "sha256": "b" * 64, "entropy": 6.1, "runtime": False,
             "analyzed": False, "note": "yara only"},
        ],
    }


def test_report_has_defanged_container_section_and_review_lines():
    rep = report.build(_report_state())

    assert rep["container"]["analyzed"] == 0
    assert rep["container"]["encrypted"] == 1
    assert rep["container"]["members"][0]["name"] == "hxxp://evil[.]example/payload.exe"

    review = rep["analyst_summary"]["review_first"]
    assert any("1 encrypted/compressed payload blob(s) inside the container could not be "
               "analyzed statically" in line for line in review)
    assert any("hxxp://evil[.]example/payload.exe" in line for line in review)
    assert any("1 executable member(s) not analyzed "
               "(cap CROWBAR_CONTAINER_MAX_ANALYZED)" in line for line in review)

    markdown = report.render_markdown(rep)
    html = report.render_html(rep)
    assert "## Container members" in markdown
    assert "<h2>Container members</h2>" in html
    assert "hxxp://evil[.]example/payload.exe" in markdown
    assert "hxxp://evil[.]example/payload.exe" in html
    assert "http://evil.example" not in markdown
    assert "http://evil.example" not in html


def test_report_evidence_row_shows_the_member():
    state = _report_state()
    state["container_members"] = []
    state["findings"] = [
        {"source": "yara", "kind": "rule", "value": "TestRule",
         "address": "app.exe!0x1", "member": "app.exe", "finding_id": "f1"},
    ]
    state["verdict"] = {
        "verdict": "needs_review",
        "reasons": [],
        "unknown_reasons": [],
        "next_actions": [],
        "coverage": {},
        "counts": {},
        "critical_findings": [
            {"id": "f1", "source": "yara", "kind": "rule", "value": "TestRule",
             "address": "app.exe!0x1", "tier": "high"},
        ],
        "medium_findings": [],
        "unverified_findings": [],
    }

    rep = report.build(state)

    assert rep["verdict_evidence"][0]["value"] == "[app.exe] TestRule"


# --------------------------------------------------------------------------- #
# Backward compatibility of the state models
# --------------------------------------------------------------------------- #
def test_old_state_and_finding_dicts_still_validate():
    state = AgentState.model_validate({"file_path": "/tmp/sample.exe"})
    assert state.container_members == []

    finding = Finding.model_validate({"source": "yara", "kind": "rule", "value": "TestRule"})
    assert finding.member == ""


def test_same_finding_in_two_members_is_kept_per_member() -> None:
    from analyzers.findings import compute_finding_id, merge_findings

    a = Finding(source="yara", kind="rule", value="Evil", member="a.exe")
    b = Finding(source="yara", kind="rule", value="Evil", member="b.dll")
    plain = Finding(source="yara", kind="rule", value="Evil")
    assert len(merge_findings([], [a, b])) == 2
    assert compute_finding_id(a) != compute_finding_id(b)
    # The sample's own findings keep their historical ID (no member suffix).
    assert compute_finding_id(plain) == compute_finding_id(
        Finding(source="yara", kind="rule", value="Evil", member="")
    )


def test_partial_extraction_is_a_note_finding_not_a_tool_error(tmp_path, monkeypatch):
    path = tmp_path / "big-installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    inner = _extractor([_spec("app.exe", b"MZ app", "pe", entropy=6.0)])

    def extract_with_note(file_path, dest_dir, listing, notes=None):
        notes.append("partial extraction: 1 of 900 entries")
        return inner(file_path, dest_dir, listing, notes)

    tools.install(monkeypatch, extract_with_note)
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))

    notes = [f for f in out["findings"] if f.source == "container" and f.kind == "partial_extraction"]
    assert len(notes) == 1 and notes[0].confidence == 0.0
    assert not any("partial" in e for e in out.get("tool_errors", []))

    rep_state = _report_state()
    rep_state["findings"].append(notes[0].model_dump())
    review = report.build(rep_state)["analyst_summary"]["review_first"]
    assert any("Container only partially extracted (partial extraction: 1 of 900 entries)" in line
               for line in review)


def test_container_records_per_member_tool_metrics(tmp_path, monkeypatch):
    path = tmp_path / "installer.exe"
    path.write_bytes(b"MZ installer")
    tools = FakeTools()
    tools.capa_error = "capa did not finish within 1 seconds (timeout)"
    specs = [_spec("app.exe", b"MZ app", "pe", entropy=6.0)]
    tools.install(monkeypatch, _extractor(specs))
    monkeypatch.setattr(nodes, "list_container", lambda file_path: _listing())

    out = nodes.container_node(_state(path))
    pairs = {(m["tool"], m["target"]): m for m in out["tool_metrics"]}
    assert {("container_extract", "main"), ("yara", "app.exe"), ("floss", "app.exe"),
            ("capa", "app.exe"), ("ghidra", "app.exe")} <= set(pairs)
    assert pairs[("capa", "app.exe")]["status"] == "timeout"
