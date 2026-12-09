"""Unit tests for entry_node and its helpers (sha256, DIE parsing, route decision)."""

from __future__ import annotations

import hashlib
import subprocess

import pytest

import nodes
from nodes import _parse_die_report, compute_sha256, decide_route, entry_node, run_die, run_yara
from state import AgentState, SampleInfo


def _node(fn):
    """Calls a node and drops its tool_metrics (measurement only, checked in test_tool_metrics)."""
    def call(state):
        out = fn(state)
        out.pop("tool_metrics", None)
        return out
    return call


def _die(*values: dict, filetype: str = "PE64") -> dict:
    return {"detects": [{"filetype": filetype, "values": list(values)}]}


OS_WIN64 = {
    "type": "Operation system",
    "name": "Windows",
    "info": "Vista[AMD64, 64-bit, Console]",
    "string": "Operation system: Windows(Vista)[AMD64, 64-bit, Console]",
}


class TestComputeSha256:
    def test_matches_hashlib(self, tmp_path) -> None:
        data = b"crowbar" * 500_000  # multiple chunks
        path = tmp_path / "a.bin"
        path.write_bytes(data)
        assert compute_sha256(str(path)) == hashlib.sha256(data).hexdigest()

    def test_empty_file(self, tmp_path) -> None:
        path = tmp_path / "empty"
        path.write_bytes(b"")
        assert compute_sha256(str(path)) == hashlib.sha256(b"").hexdigest()

    def test_missing_file_returns_empty_string(self, tmp_path) -> None:
        assert compute_sha256(str(tmp_path / "missing")) == ""


class TestParseDieReport:
    def test_pe_with_upx(self) -> None:
        report = _die(
            OS_WIN64,
            {"type": "Compiler", "name": "Microsoft Visual C/C++"},
            {"type": "Packer", "name": "UPX", "version": "3.96"},
        )
        info = _parse_die_report(report)
        assert info["file_type"] == "PE"
        assert info["arch"] == "x86-64"
        assert info["packer"] == "UPX"
        assert info["compiler"] == "Microsoft Visual C/C++"

    def test_no_packer_gives_none(self) -> None:
        assert _parse_die_report(_die(OS_WIN64))["packer"] == "none"

    @pytest.mark.parametrize(
        "info_text, expected",
        [("[I386, 32-bit]", "x86"), ("[AMD64, 64-bit]", "x86-64"), ("[ARM64, 64-bit]", "arm64")],
    )
    def test_arch_normalization(self, info_text: str, expected: str) -> None:
        report = _die({"type": "Operation system", "name": "X", "info": info_text})
        assert _parse_die_report(report)["arch"] == expected

    @pytest.mark.parametrize("filetype, expected", [("PE32", "PE"), ("ELF64", "ELF"), ("MACH64", "Mach-O"), ("Binary", "Binary")])
    def test_file_type_normalization(self, filetype: str, expected: str) -> None:
        assert _parse_die_report(_die(filetype=filetype))["file_type"] == expected

    @pytest.mark.parametrize("report", [{}, {"detects": None}, {"detects": []}, {"detects": ["x"]}])
    def test_unexpected_structure_returns_empty(self, report: dict) -> None:
        assert _parse_die_report(report) == {}

    def test_malformed_values_do_not_crash(self) -> None:
        report = _die(None, 5, {"type": None, "name": None}, {"type": "Packer", "name": "UPX"})  # type: ignore[arg-type]
        assert _parse_die_report(report)["packer"] == "UPX"


class TestDecideRoute:
    def test_default_is_native(self) -> None:
        assert decide_route({}, []) == "native"

    def test_dotnet_from_library_name(self) -> None:
        info = _parse_die_report(_die({"type": "Library", "name": ".NET", "version": "v4.0"}))
        assert decide_route(info, []) == "dotnet"

    def test_dotnet_from_csharp_language(self) -> None:
        assert decide_route({"language": "C#"}, []) == "dotnet"

    def test_python_from_pyinstaller_packer(self) -> None:
        info = _parse_die_report(_die({"type": "Packer", "name": "PyInstaller"}))
        assert decide_route(info, []) == "python"

    def test_upx_stays_native(self) -> None:
        info = _parse_die_report(_die({"type": "Packer", "name": "UPX"}))
        assert decide_route(info, []) == "native"

    def test_known_malware_yara_wins(self) -> None:
        yara = [{"rule": "r", "meta": {"classification": "known_malware"}}]
        assert decide_route({"language": "C#"}, yara) == "fast_track"

    def test_other_yara_match_does_not_fast_track(self) -> None:
        assert decide_route({}, [{"rule": "r", "meta": {}}]) == "native"


class TestRunDie:
    def test_tool_missing_returns_empty(self, monkeypatch) -> None:
        def boom(*a, **k):
            raise FileNotFoundError("diec")

        monkeypatch.setattr(nodes.subprocess, "run", boom)
        assert run_die("x.exe") == {}

    def test_timeout_returns_empty(self, monkeypatch) -> None:
        def boom(*a, **k):
            raise subprocess.TimeoutExpired("diec", 1)

        monkeypatch.setattr(nodes.subprocess, "run", boom)
        assert run_die("x.exe") == {}

    @pytest.mark.parametrize("stdout, code", [("not json", 0), ("[]", 0), ("{}", 1)])
    def test_bad_output_returns_empty(self, monkeypatch, stdout: str, code: int) -> None:
        proc = subprocess.CompletedProcess(["diec"], code, stdout=stdout, stderr="err")
        monkeypatch.setattr(nodes.subprocess, "run", lambda *a, **k: proc)
        assert run_die("x.exe") == {}

    def test_success_parses_output(self, monkeypatch) -> None:
        import json

        proc = subprocess.CompletedProcess(["diec"], 0, stdout=json.dumps(_die(OS_WIN64)), stderr="")
        monkeypatch.setattr(nodes.subprocess, "run", lambda *a, **k: proc)
        assert run_die("x.exe")["arch"] == "x86-64"


class TestRunYara:
    def test_no_rules_dir_returns_empty(self, monkeypatch) -> None:
        monkeypatch.delenv("CROWBAR_YARA_RULES", raising=False)
        assert run_yara("x.exe") == []

    def test_missing_rules_dir_returns_empty(self, tmp_path) -> None:
        assert run_yara("x.exe", str(tmp_path / "missing")) == []


class TestEntryNode:
    def test_populates_sample_and_route(self, tmp_path, monkeypatch) -> None:
        path = tmp_path / "s.exe"
        path.write_bytes(b"MZ")
        die = _parse_die_report(_die(OS_WIN64, {"type": "Packer", "name": "UPX"}))
        monkeypatch.setattr(nodes, "run_die", lambda p: die)
        monkeypatch.setattr(nodes, "run_yara", lambda p, rules_dir="", errors=None: [])

        out = entry_node(AgentState(file_path=str(path)))

        assert out["route_flag"] == "native"
        sample = out["sample"]
        assert isinstance(sample, SampleInfo)
        assert sample.sha256 == hashlib.sha256(b"MZ").hexdigest()
        assert (sample.file_type, sample.arch, sample.packer, sample.route) == ("PE", "x86-64", "UPX", "native")

    def test_route_written_to_both_fields(self, tmp_path, monkeypatch) -> None:
        path = tmp_path / "s.exe"
        path.write_bytes(b"x")
        monkeypatch.setattr(nodes, "run_die", lambda p: {"language": "C#", "detected": ".NET"})
        monkeypatch.setattr(nodes, "run_yara", lambda p, rules_dir="", errors=None: [])
        out = entry_node(AgentState(file_path=str(path)))
        assert out["route_flag"] == out["sample"].route == "dotnet"

    def test_tools_missing_keeps_defaults_and_does_not_crash(self, tmp_path, monkeypatch) -> None:
        path = tmp_path / "s.bin"
        path.write_bytes(b"x")
        monkeypatch.setattr(nodes, "run_die", lambda p: {})
        monkeypatch.setattr(nodes, "run_yara", lambda p, rules_dir="", errors=None: [])
        out = entry_node(AgentState(file_path=str(path)))
        sample = out["sample"]
        assert (sample.file_type, sample.arch, sample.packer) == ("unknown", "unknown", "unknown")
        assert sample.route == out["route_flag"] == "native"
        assert sample.sha256

    def test_missing_file_does_not_crash(self, tmp_path) -> None:
        out = entry_node(AgentState(file_path=str(tmp_path / "missing.exe")))
        assert out["sample"].sha256 == ""
        assert out["route_flag"] == "native"


class TestUnpackNativeNode:
    @staticmethod
    def _state(path, packer):
        return AgentState(file_path=str(path), sample=SampleInfo(sha256="orig", packer=packer))

    @pytest.mark.parametrize("packer", ["unknown", "none", "ASPack", ""])
    def test_non_upx_does_nothing(self, tmp_path, monkeypatch, packer: str) -> None:
        def boom(*a, **k):
            raise AssertionError("upx must not be called")

        monkeypatch.setattr(nodes.subprocess, "run", boom)
        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe", packer)) == {}

    @pytest.mark.parametrize("packer", ["UPX", "upx", "UPX(3.96)"])
    def test_upx_success_returns_unpacked_path(self, tmp_path, monkeypatch, packer: str) -> None:
        src = tmp_path / "a.exe"
        src.write_bytes(b"packed")
        calls = []

        def fake_run(cmd, **kwargs):
            calls.append((cmd, kwargs))
            with open(cmd[3], "wb") as fh:  # -o <dst>
                fh.write(b"unpacked")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        monkeypatch.setattr(nodes.subprocess, "run", fake_run)
        out = _node(nodes.unpack_native_node)(self._state(src, packer))

        assert out == {"file_path": str(src) + ".unpacked"}
        cmd, kwargs = calls[0]
        assert cmd == ["upx", "-d", "-o", str(src) + ".unpacked", str(src)]
        assert kwargs["timeout"] == 60
        assert src.read_bytes() == b"packed"  # original file was not modified

    def test_stale_output_is_removed_before_run(self, tmp_path, monkeypatch) -> None:
        src = tmp_path / "a.exe"
        src.write_bytes(b"p")
        stale = tmp_path / "a.exe.unpacked"
        stale.write_bytes(b"old")
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["existed"] = stale.exists()
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="CantUnpackException")

        monkeypatch.setattr(nodes.subprocess, "run", fake_run)
        assert _node(nodes.unpack_native_node)(self._state(src, "UPX")) == {}
        assert seen["existed"] is False
        assert not stale.exists()

    def test_nonzero_exit_returns_empty_and_cleans_partial(self, tmp_path, monkeypatch) -> None:
        src = tmp_path / "a.exe"
        src.write_bytes(b"p")

        def fake_run(cmd, **kwargs):
            with open(cmd[3], "wb") as fh:
                fh.write(b"partial")
            return subprocess.CompletedProcess(cmd, 2, stdout="", stderr="bad header")

        monkeypatch.setattr(nodes.subprocess, "run", fake_run)
        assert _node(nodes.unpack_native_node)(self._state(src, "UPX")) == {}
        assert not (tmp_path / "a.exe.unpacked").exists()

    def test_exit_zero_but_no_output_file(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(
            nodes.subprocess, "run", lambda cmd, **k: subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        )
        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe", "UPX")) == {}

    @pytest.mark.parametrize("exc", [FileNotFoundError("upx"), subprocess.TimeoutExpired("upx", 60), OSError("x")])
    def test_tool_errors_return_empty(self, tmp_path, monkeypatch, exc: Exception) -> None:
        def boom(*a, **k):
            raise exc

        monkeypatch.setattr(nodes.subprocess, "run", boom)
        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe", "UPX")) == {}


class TestHeaderArch:
    @staticmethod
    def _pe(machine: int) -> bytes:
        head = bytearray(b"MZ" + b"\x00" * 0x7E)
        head[0x3C:0x40] = (0x80).to_bytes(4, "little")
        return bytes(head) + b"PE\x00\x00" + machine.to_bytes(2, "little") + b"\x00" * 64

    @staticmethod
    def _elf(machine: int, big_endian: bool = False) -> bytes:
        head = bytearray(b"\x7fELF" + b"\x00" * 60)
        head[4] = 1
        head[5] = 2 if big_endian else 1
        head[0x12:0x14] = machine.to_bytes(2, "big" if big_endian else "little")
        return bytes(head)

    @pytest.mark.parametrize(("machine", "expected"), [
        (0x014C, "x86"), (0x8664, "x86-64"), (0xAA64, "arm64"), (0x01C4, "arm"),
    ])
    def test_pe_machine(self, tmp_path, machine, expected) -> None:
        path = tmp_path / "a.exe"
        path.write_bytes(self._pe(machine))
        assert nodes.header_arch(str(path)) == expected

    @pytest.mark.parametrize(("machine", "big", "expected"), [
        (62, False, "x86-64"), (3, False, "x86"), (40, False, "arm"), (183, False, "arm64"),
        (8, True, "mips"), (8, False, "mips"),
    ])
    def test_elf_machine_both_endians(self, tmp_path, machine, big, expected) -> None:
        path = tmp_path / "a.elf"
        path.write_bytes(self._elf(machine, big))
        assert nodes.header_arch(str(path)) == expected

    @pytest.mark.parametrize("data", [
        b"", b"MZ", b"MZ" + b"\xff" * 0x40, b"\x7fELF", b"plain text\n", b"MZ" + b"\x00" * 0x3A + b"\x00\x01\x00\x00",
    ])
    def test_malformed_or_unknown_returns_none(self, tmp_path, data) -> None:
        path = tmp_path / "x"
        path.write_bytes(data)
        assert nodes.header_arch(str(path)) is None

    def test_missing_file_returns_none(self, tmp_path) -> None:
        assert nodes.header_arch(str(tmp_path / "missing")) is None

    def test_entry_node_prefers_header_over_missing_die_arch(self, tmp_path, monkeypatch) -> None:
        path = tmp_path / "a.elf"
        path.write_bytes(self._elf(8, big_endian=True))
        monkeypatch.setattr(nodes, "run_die", lambda _p: {"file_type": "ELF", "packer": "none"})
        monkeypatch.setattr(nodes, "run_yara", lambda _p, **kwargs: [])
        out = entry_node(AgentState(file_path=str(path), sample=SampleInfo()))
        assert out["sample"].arch == "mips"


class TestUnpackNativeNodeRepair:
    @staticmethod
    def _state(path, packer="UPX"):
        return AgentState(file_path=str(path), sample=SampleInfo(sha256="orig", packer=packer))

    def test_first_attempt_succeeds_skips_repair(self, tmp_path, monkeypatch) -> None:
        src = tmp_path / "a.exe"
        src.write_bytes(b"packed")
        calls = []

        def fake_unpack(s, d):
            calls.append((s, d))
            return True

        def repair_boom(*a, **k):
            raise AssertionError("repair must not be called when upx succeeds")

        monkeypatch.setattr(nodes, "_run_upx_unpack", fake_unpack)
        monkeypatch.setattr(nodes, "repair_upx_elf", repair_boom)

        out = _node(nodes.unpack_native_node)(self._state(src))

        assert out == {"file_path": str(src) + ".unpacked"}
        assert calls == [(str(src), str(src) + ".unpacked")]

    def test_repair_success_returns_path_and_finding(self, tmp_path, monkeypatch) -> None:
        src = tmp_path / "a.exe"
        src.write_bytes(b"packed")
        calls = []
        repaired_paths = []

        def fake_unpack(s, d):
            calls.append((s, d))
            return s != str(src)  # first attempt fails, repaired copy unpacks

        def fake_repair(s, d):
            repaired_paths.append((s, d))
            return ["removed 900 trailing bytes"]

        monkeypatch.setattr(nodes, "_run_upx_unpack", fake_unpack)
        monkeypatch.setattr(nodes, "repair_upx_elf", fake_repair)

        out = _node(nodes.unpack_native_node)(self._state(src))

        assert out["file_path"] == str(src) + ".unpacked"
        finding = out["findings"][0]
        assert (finding.source, finding.kind, finding.confidence) == ("unpack", "upx_tampered", 0.5)
        assert finding.value == "removed 900 trailing bytes"
        assert repaired_paths[0][0] == str(src)
        assert len(calls) == 2
        assert calls[1][0] == repaired_paths[0][1]

    def test_repair_returns_empty_returns_empty_dict(self, tmp_path, monkeypatch) -> None:
        calls = []

        def fake_unpack(s, d):
            calls.append((s, d))
            return False

        monkeypatch.setattr(nodes, "_run_upx_unpack", fake_unpack)
        monkeypatch.setattr(nodes, "repair_upx_elf", lambda s, d: [])

        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe")) == {}
        assert len(calls) == 1

    def test_repaired_unpack_failure_returns_empty_dict(self, tmp_path, monkeypatch) -> None:
        def fake_unpack(s, d):
            return False

        monkeypatch.setattr(nodes, "_run_upx_unpack", fake_unpack)
        monkeypatch.setattr(nodes, "repair_upx_elf", lambda s, d: ["removed 10 trailing bytes"])

        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe")) == {}

    def test_repair_raising_is_swallowed(self, tmp_path, monkeypatch) -> None:
        def repair_boom(s, d):
            raise RuntimeError("boom")

        monkeypatch.setattr(nodes, "_run_upx_unpack", lambda s, d: False)
        monkeypatch.setattr(nodes, "repair_upx_elf", repair_boom)

        assert _node(nodes.unpack_native_node)(self._state(tmp_path / "a.exe")) == {}
