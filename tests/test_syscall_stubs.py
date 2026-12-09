"""Tests for syscall-stub detection (pure logic + fake Ghidra objects)."""

from __future__ import annotations

import json
import subprocess
import sys
import types

import pytest

import export_functions as ef
import ghidra_runner
import nodes
from state import AgentState, DecompiledFunction, Finding


def _node(fn):
    """Calls a node and drops its tool_metrics (measurement only, checked in test_tool_metrics)."""
    def call(state):
        out = fn(state)
        out.pop("tool_metrics", None)
        return out
    return call


def _ins(mnemonic, regs=(), scalars=(), is_call=False):
    """Instruction dict in the format expected by ``classify_syscall_stub``."""
    return {
        "mnemonic": mnemonic.lower(),
        "regs": list(regs),
        "scalars": list(scalars),
        "is_call": is_call,
    }


def _mov(reg, value):
    return _ins("mov", [reg, None], [None, value])


# --------------------------------------------------------------------------- #
# classify_syscall_stub: one positive case per ABI
# --------------------------------------------------------------------------- #
class TestClassifySyscallStubPositive:
    def test_x86_64(self) -> None:
        assert ef.classify_syscall_stub(
            "x86-64", [_mov("eax", 0x2A), _ins("syscall")], 8, {"x86-64": {0x2A: "connect"}}
        ) == {"syscall": "connect", "number": 0x2A}

    def test_x86(self) -> None:
        instructions = [_mov("eax", 0xB), _ins("int", scalars=[0x80])]
        assert ef.classify_syscall_stub(
            "x86", instructions, 8, {"x86": {0xB: "execve"}}
        ) == {"syscall": "execve", "number": 0xB}

    def test_arm_eabi(self) -> None:
        instructions = [_mov("r7", 0x11B), _ins("svc", scalars=[0])]
        assert ef.classify_syscall_stub(
            "arm", instructions, 8, {"arm": {0x11B: "connect"}}
        ) == {"syscall": "connect", "number": 0x11B}

    def test_arm_oabi_immediate(self) -> None:
        assert ef.classify_syscall_stub(
            "arm", [_ins("swi", scalars=[0x90000B])], 4, {"arm": {0xB: "execve"}}
        ) == {"syscall": "execve", "number": 0xB}

    def test_arm64(self) -> None:
        instructions = [_mov("x8", 0xCB), _ins("svc", scalars=[0])]
        assert ef.classify_syscall_stub(
            "arm64", instructions, 8, {"arm64": {0xCB: "connect"}}
        ) == {"syscall": "connect", "number": 0xCB}

    def test_mips_li(self) -> None:
        instructions = [_ins("li", ["v0", None], [None, 0xFAA]), _ins("syscall")]
        assert ef.classify_syscall_stub(
            "mips", instructions, 8, {"mips": {0xFAA: "execve"}}
        ) == {"syscall": "execve", "number": 0xFAA}

    def test_mips_addiu_zero(self) -> None:
        instructions = [
            _ins("addiu", ["v0", "zero", None], [None, None, 0xFAB]),
            _ins("syscall"),
        ]
        assert ef.classify_syscall_stub(
            "mips", instructions, 8, {"mips": {0xFAB: "ptrace"}}
        ) == {"syscall": "ptrace", "number": 0xFAB}

    def test_x86_64_xor_zero(self) -> None:
        instructions = [
            _ins("xor", ["eax", "eax"], [None, None]),
            _ins("syscall"),
        ]
        assert ef.classify_syscall_stub(
            "x86-64", instructions, 4, {"x86-64": {0: "read"}}
        ) == {"syscall": "read", "number": 0}

    def test_call_before_immediate_load_is_allowed(self) -> None:
        instructions = [
            _ins("call", is_call=True),
            _mov("eax", 0x2A),
            _ins("syscall"),
        ]
        assert ef.classify_syscall_stub(
            "x86-64", instructions, 12, {"x86-64": {0x2A: "connect"}}
        ) == {"syscall": "connect", "number": 0x2A}


# --------------------------------------------------------------------------- #
# classify_syscall_stub: fail-closed cases
# --------------------------------------------------------------------------- #
class TestClassifySyscallStubNegative:
    TABLE = {"x86-64": {0x2A: "connect"}}
    POSITIVE = [_mov("eax", 0x2A), _ins("syscall")]

    def test_unknown_abi(self) -> None:
        assert ef.classify_syscall_stub("sparc", self.POSITIVE, 8, self.TABLE) is None

    def test_empty_table(self) -> None:
        assert ef.classify_syscall_stub("x86-64", self.POSITIVE, 8, {"x86-64": {}}) is None
        assert ef.classify_syscall_stub("x86-64", self.POSITIVE, 8, {}) is None

    def test_two_syscall_instructions(self) -> None:
        instructions = [*self.POSITIVE, _ins("syscall")]
        assert ef.classify_syscall_stub("x86-64", instructions, 8, self.TABLE) is None

    def test_too_many_instructions(self) -> None:
        instructions = [_mov("eax", 0x2A)] + [_ins("nop")] * ef.MAX_STUB_INSTRUCTIONS
        assert len(instructions) > ef.MAX_STUB_INSTRUCTIONS
        assert ef.classify_syscall_stub("x86-64", instructions, 8, self.TABLE) is None

    def test_size_zero_or_too_large(self) -> None:
        assert ef.classify_syscall_stub("x86-64", self.POSITIVE, 0, self.TABLE) is None
        assert ef.classify_syscall_stub(
            "x86-64", self.POSITIVE, ef.MAX_STUB_BYTES + 1, self.TABLE
        ) is None

    def test_number_loaded_from_memory_or_register_copy(self) -> None:
        memory = [_ins("mov", ["eax", None], [None, None]), _ins("syscall")]
        copy = [_ins("mov", ["eax", "ebx"], [None, None]), _ins("syscall")]
        assert ef.classify_syscall_stub("x86-64", memory, 8, self.TABLE) is None
        assert ef.classify_syscall_stub("x86-64", copy, 8, self.TABLE) is None

    def test_no_write_to_number_register(self) -> None:
        instructions = [_ins("nop"), _ins("syscall")]
        assert ef.classify_syscall_stub("x86-64", instructions, 8, self.TABLE) is None

    def test_number_missing_from_table(self) -> None:
        instructions = [_mov("eax", 0x99), _ins("syscall")]
        assert ef.classify_syscall_stub("x86-64", instructions, 8, self.TABLE) is None

    def test_two_calls(self) -> None:
        instructions = [
            _ins("call", is_call=True),
            _ins("call", is_call=True),
            _mov("eax", 0x2A),
            _ins("syscall"),
        ]
        assert ef.classify_syscall_stub("x86-64", instructions, 16, self.TABLE) is None

    def test_call_after_write_is_fail_closed(self) -> None:
        instructions = [
            _mov("eax", 0x2A),
            _ins("call", is_call=True),
            _ins("syscall"),
        ]
        assert ef.classify_syscall_stub("x86-64", instructions, 12, self.TABLE) is None

    def test_garbage_input_never_raises(self) -> None:
        assert ef.classify_syscall_stub(None, None, None, None) is None
        assert ef.classify_syscall_stub("x86-64", "not a list", 8, self.TABLE) is None
        assert ef.classify_syscall_stub("x86-64", [None, "x"], 8, self.TABLE) is None
        assert ef.classify_syscall_stub("x86-64", self.POSITIVE, "bad", self.TABLE) is None


# --------------------------------------------------------------------------- #
# read_syscall_tables
# --------------------------------------------------------------------------- #
class TestReadSyscallTables:
    def test_converts_keys_to_int(self, tmp_path) -> None:
        path = tmp_path / "in.json"
        path.write_text(json.dumps({"syscall_tables": {"x86-64": {"42": "connect", "0": "read"}}}))
        assert ef.read_syscall_tables(str(path)) == {"x86-64": {42: "connect", 0: "read"}}

    def test_missing_or_bad_data_returns_empty(self, tmp_path) -> None:
        path = tmp_path / "in.json"
        path.write_text(json.dumps({"hints": []}))
        assert ef.read_syscall_tables(str(path)) == {}
        path.write_text(json.dumps({"syscall_tables": []}))
        assert ef.read_syscall_tables(str(path)) == {}
        path.write_text("{not json")
        assert ef.read_syscall_tables(str(path)) == {}
        assert ef.read_syscall_tables(str(tmp_path / "missing.json")) == {}

    def test_skips_bad_numbers_and_names(self, tmp_path) -> None:
        path = tmp_path / "in.json"
        path.write_text(json.dumps({"syscall_tables": {
            "x86-64": {"42": "connect", "bad": "x", "43": "", "44": 5},
            "broken": "nope",
        }}))
        assert ef.read_syscall_tables(str(path)) == {"x86-64": {42: "connect"}}


# --------------------------------------------------------------------------- #
# library_reason(..., syscall=...)
# --------------------------------------------------------------------------- #
class _ReasonFunc:
    def __init__(self, name="FUN_1", thunk=False, external=False):
        self.name, self.thunk, self.external = name, thunk, external

    def getName(self):
        return self.name

    def isThunk(self):
        return self.thunk

    def isExternal(self):
        return self.external


class TestLibraryReasonSyscall:
    def test_syscall_stub_reason(self) -> None:
        assert ef.library_reason(_ReasonFunc(), 64, syscall="connect") == "syscall_stub"

    def test_thunk_and_external_take_precedence(self) -> None:
        assert ef.library_reason(_ReasonFunc(thunk=True), 64, syscall="connect") == "thunk"
        assert ef.library_reason(_ReasonFunc(external=True), 64, syscall="connect") == "external"

    def test_no_syscall_keeps_old_behavior(self) -> None:
        assert ef.library_reason(_ReasonFunc(name="_Z3foov"), 64) == "prefix"
        assert ef.library_reason(_ReasonFunc(), 4) == "size"
        assert ef.is_library_heuristic(_ReasonFunc(), 64) is False


# --------------------------------------------------------------------------- #
# Fake Ghidra objects for the API glue
# --------------------------------------------------------------------------- #
class _Addr:
    def __init__(self, offset):
        self.offset = offset

    def getOffset(self):
        return self.offset

    def __eq__(self, other):
        return isinstance(other, _Addr) and other.offset == self.offset

    def __hash__(self):
        return hash(self.offset)


class _Register:
    def __init__(self, name):
        self.name = name

    def getName(self):
        return self.name


class _Scalar:
    def __init__(self, value):
        self.value = value

    def getValue(self):
        return self.value


class _Flow:
    def __init__(self, is_call):
        self.is_call = is_call

    def isCall(self):
        return self.is_call


class _Instruction:
    def __init__(self, mnemonic, regs=(), scalars=(), is_call=False):
        self.mnemonic = mnemonic
        self.regs = list(regs)
        self.scalars = list(scalars)
        self.is_call = is_call

    def getMnemonicString(self):
        return self.mnemonic

    def getNumOperands(self):
        return max(len(self.regs), len(self.scalars))

    def getRegister(self, index):
        if index < len(self.regs) and self.regs[index] is not None:
            return _Register(self.regs[index])
        return None

    def getScalar(self, index):
        if index < len(self.scalars) and self.scalars[index] is not None:
            return _Scalar(self.scalars[index])
        return None

    def getFlowType(self):
        return _Flow(self.is_call)


def _x86_64_connect():
    return [
        _Instruction("MOV", ["eax", None], [None, 0x2A]),
        _Instruction("SYSCALL"),
    ]


class _Body:
    def __init__(self, func):
        self.func = func
        self.instructions = func.instructions

    def getNumAddresses(self):
        return self.func.size


class _Func:
    def __init__(self, entry, size=0x10, name=None, instructions=None, thunk=False,
                 external=False, callees=()):
        self.entry = entry
        self.size = size
        self.name = name or f"FUN_{entry:x}"
        self.instructions = list(instructions or [])
        self.thunk = thunk
        self.external = external
        self.callees = list(callees)
        self.rename_calls = []
        self.fail_renames = 0

    def getEntryPoint(self):
        return _Addr(self.entry)

    def getBody(self):
        return _Body(self)

    def getName(self):
        return self.name

    def setName(self, name, source):
        self.rename_calls.append((name, source))
        if self.fail_renames > 0:
            self.fail_renames -= 1
            raise RuntimeError("name collision")
        self.name = name

    def isThunk(self):
        return self.thunk

    def isExternal(self):
        return self.external

    def getCalledFunctions(self, monitor):
        return list(self.callees)

    def getCallingFunctions(self, monitor):
        return []


class _Program:
    def __init__(self, functions, executable_format="ELF", processor="x86", bits=64):
        self.functions = list(functions)
        self.executable_format = executable_format
        self.processor = processor
        self.bits = bits

    def getExecutableFormat(self):
        return self.executable_format

    def getLanguage(self):
        prog = self

        class _Processor:
            def toString(self):
                return prog.processor

        class _Description:
            def getSize(self):
                return prog.bits

        class _Language:
            def getProcessor(self):
                return _Processor()

            def getLanguageDescription(self):
                return _Description()

        return _Language()

    def getEntryPoint(self):
        return _Addr(self.functions[0].entry) if self.functions else None

    def getFunctionManager(self):
        prog = self

        def containing(_self, addr):
            return next((f for f in prog.functions if f.entry <= addr.getOffset() < f.entry + f.size), None)

        return type("FM", (), {
            "getFunctions": lambda _self, forward: list(prog.functions),
            "getFunctionContaining": containing,
        })()

    def getListing(self):
        return type("Listing", (), {
            "getInstructions": lambda _self, body, forward: list(body.instructions),
        })()

    def getReferenceManager(self):
        return type("RM", (), {"getReferencesTo": lambda _self, addr: []})()


@pytest.fixture
def fake_ghidra(monkeypatch):
    """Installs fake Ghidra modules/globals; returns (program_installer, captured)."""
    captured = {"errors": [], "prints": [], "args": []}

    def install(program):
        monkeypatch.setattr(ef, "currentProgram", program, raising=False)
        monkeypatch.setattr(ef, "printerr", captured["errors"].append, raising=False)
        monkeypatch.setattr(ef, "println", captured["prints"].append, raising=False)
        monkeypatch.setattr(ef, "getScriptArgs", lambda: captured["args"], raising=False)
        monkeypatch.setattr(ef, "toAddr", lambda n: _Addr(n), raising=False)
        monkeypatch.setattr(
            ef, "getFunctionContaining",
            lambda addr: program.getFunctionManager().getFunctionContaining(addr) if program else None,
            raising=False,
        )

        class _DecompInterface:
            def openProgram(self, prog):
                pass

            def dispose(self):
                pass

        symbol = types.ModuleType("ghidra.program.model.symbol")
        symbol.SourceType = type("SourceType", (), {"ANALYSIS": "analysis"})
        decompiler = types.ModuleType("ghidra.app.decompiler")
        decompiler.DecompInterface = _DecompInterface
        task = types.ModuleType("ghidra.util.task")
        task.TaskMonitor = type("TaskMonitor", (), {"DUMMY": object()})
        modules = {
            "ghidra": types.ModuleType("ghidra"),
            "ghidra.app": types.ModuleType("ghidra.app"),
            "ghidra.app.decompiler": decompiler,
            "ghidra.program": types.ModuleType("ghidra.program"),
            "ghidra.program.model": types.ModuleType("ghidra.program.model"),
            "ghidra.program.model.symbol": symbol,
            "ghidra.program.util": types.ModuleType("ghidra.program.util"),
            "ghidra.util": types.ModuleType("ghidra.util"),
            "ghidra.util.task": task,
        }
        for name, module in modules.items():
            monkeypatch.setitem(sys.modules, name, module)
        return captured

    return install


# --------------------------------------------------------------------------- #
# ghidra_abi
# --------------------------------------------------------------------------- #
class TestGhidraAbi:
    def test_elf_abis(self, fake_ghidra) -> None:
        cases = [
            (("ELF", "x86", 64), "x86-64"),
            (("ELF", "x86", 32), "x86"),
            (("ELF", "ARM", 32), "arm"),
            (("ELF", "AARCH64", 64), "arm64"),
            (("ELF", "MIPS", 32), "mips"),
        ]
        for (fmt, processor, bits), expected in cases:
            fake_ghidra(_Program([], fmt, processor, bits))
            assert ef.ghidra_abi() == expected

    def test_non_elf_and_unknown_processors(self, fake_ghidra) -> None:
        fake_ghidra(_Program([], "Portable Executable (PE)", "x86", 64))
        assert ef.ghidra_abi() is None
        fake_ghidra(_Program([], "Mac OS X Mach-O", "x86", 64))
        assert ef.ghidra_abi() is None
        fake_ghidra(_Program([], "ELF", "MIPS", 64))
        assert ef.ghidra_abi() is None
        fake_ghidra(_Program([], "ELF", "PowerPC", 32))
        assert ef.ghidra_abi() is None

    def test_broken_program_does_not_raise(self, fake_ghidra) -> None:
        fake_ghidra(None)
        assert ef.ghidra_abi() is None


class TestDetectSyscallStubs:
    def test_renames_fun_stub_and_reports_it(self, fake_ghidra) -> None:
        stub = _Func(0x401000, instructions=_x86_64_connect())
        fake_ghidra(_Program([stub]))
        hits = ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}})
        assert hits == {"0x401000": "connect"}
        assert stub.getName() == "connect"
        assert stub.rename_calls[0][1] == "analysis"

    def test_already_named_function_is_not_renamed_but_reported(self, fake_ghidra) -> None:
        stub = _Func(0x401000, name="my_wrapper", instructions=_x86_64_connect())
        fake_ghidra(_Program([stub]))
        hits = ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}})
        assert hits == {"0x401000": "connect"}
        assert stub.getName() == "my_wrapper"
        assert stub.rename_calls == []

    def test_rename_failure_falls_back_to_name_with_offset(self, fake_ghidra) -> None:
        stub = _Func(0x401000, instructions=_x86_64_connect())
        stub.fail_renames = 1
        fake_ghidra(_Program([stub]))
        hits = ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}})
        assert hits == {"0x401000": "connect"}
        assert stub.getName() == "connect_401000"

    def test_rename_totally_failing_keeps_old_name(self, fake_ghidra) -> None:
        stub = _Func(0x401000, instructions=_x86_64_connect())
        stub.fail_renames = 2
        fake_ghidra(_Program([stub]))
        hits = ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}})
        assert hits == {"0x401000": "connect"}
        assert stub.getName() == "FUN_401000"

    def test_large_function_is_not_inspected(self, fake_ghidra) -> None:
        stub = _Func(0x401000, size=ef.MAX_STUB_BYTES + 1, instructions=_x86_64_connect())
        fake_ghidra(_Program([stub]))
        assert ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}}) == {}

    def test_caller_of_renamed_stub_gets_dangerous_api_bonus(self, fake_ghidra) -> None:
        stub = _Func(0x401000, instructions=_x86_64_connect())
        caller = _Func(0x402000, size=0x40, callees=[stub])
        fake_ghidra(_Program([caller, stub]))
        hits = ef.detect_syscall_stubs("x86-64", {"x86-64": {0x2A: "connect"}})
        records = {r["offset"]: r for r in ef.collect_records({}, set(), syscall_stubs=hits)}
        assert records["0x402000"]["priority"] == ef.DANGEROUS_API_BONUS
        assert records["0x401000"]["is_library"] is True
        assert records["0x401000"]["syscall"] == "connect"


# --------------------------------------------------------------------------- #
# collect_records: syscall stub soft-library behavior
# --------------------------------------------------------------------------- #
class TestCollectRecordsSyscallStub:
    def test_plain_stub_is_library_and_keeps_syscall(self, fake_ghidra) -> None:
        fake_ghidra(_Program([_Func(0x400000, name="entry"), _Func(0x401000)]))
        records = {r["offset"]: r for r in ef.collect_records(
            {}, set(), syscall_stubs={"0x401000": "connect"})}
        record = records["0x401000"]
        assert record["is_library"] is True
        assert record["priority"] == 0
        assert record["syscall"] == "connect"

    def test_capa_or_ioc_keeps_stub_out_of_library(self, fake_ghidra) -> None:
        fake_ghidra(_Program([_Func(0x400000, name="entry"), _Func(0x401000), _Func(0x401100)]))
        records = {r["offset"]: r for r in ef.collect_records(
            {"0x401000": ["rule"]}, set(),
            {"0x401100": ["10.0.0.1"]},
            {"0x401000": "connect", "0x401100": "execve"},
        )}
        assert records["0x401000"]["is_library"] is False
        assert records["0x401000"]["priority"] == ef.CAPA_HIT_BONUS
        assert records["0x401100"]["is_library"] is False
        assert records["0x401100"]["priority"] == ef.IOC_REFERENCE_BONUS

    def test_entry_syscall_stub_is_not_library(self, fake_ghidra) -> None:
        fake_ghidra(_Program([_Func(0x401000, name="main")]))
        (record,) = ef.collect_records({}, set(), syscall_stubs={"0x401000": "connect"})
        assert record["is_library"] is False


# --------------------------------------------------------------------------- #
# main(): detection before scoring + extra syscall records in the output
# --------------------------------------------------------------------------- #
class TestMainSyscallStubs:
    def test_main_renames_before_scoring_and_appends_stub_records(self, fake_ghidra, tmp_path) -> None:
        stub = _Func(0x401000, instructions=_x86_64_connect())
        caller = _Func(0x402000, size=0x40, callees=[stub])
        entry = _Func(0x400000, size=0x40, name="main")
        captured = fake_ghidra(_Program([entry, caller, stub]))

        input_path = tmp_path / "in.json"
        out_path = tmp_path / "out.json"
        input_path.write_text(json.dumps({
            "hints": [],
            "findings": [],
            "combo_apis": {},
            "decoded_hints": [],
            "syscall_tables": {"x86-64": {"42": "connect"}},
        }), encoding="utf-8")
        captured["args"] = [str(input_path), str(out_path)]

        ef.main()

        output = json.loads(out_path.read_text(encoding="utf-8"))
        by_offset = {r["offset"]: r for r in output}
        assert stub.getName() == "connect"
        assert by_offset["0x401000"]["syscall"] == "connect"
        assert by_offset["0x401000"]["c_code"] == ""
        # The caller is decompiled via its renamed connect callee (dangerous API bonus).
        assert by_offset["0x402000"]["priority"] == ef.DANGEROUS_API_BONUS
        assert any("detected 1 syscall stubs" in line for line in captured["prints"])


# --------------------------------------------------------------------------- #
# ghidra_runner payload
# --------------------------------------------------------------------------- #
class TestGhidraRunnerPayload:
    def test_payload_contains_syscall_tables(self, monkeypatch) -> None:
        seen = {}

        def fake_run(cmd, **kwargs):
            seen["input"] = json.load(open(cmd[cmd.index("-postScript") + 2], encoding="utf-8"))
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="x")

        monkeypatch.setattr(ghidra_runner, "_find_analyze_headless", lambda: "analyzeHeadless")
        monkeypatch.setattr(ghidra_runner, "_run_process_group", fake_run)

        assert ghidra_runner.run_ghidra("sample", []) == []
        tables = seen["input"]["syscall_tables"]
        assert "x86-64" in tables and "42" in tables["x86-64"]
        assert tables["x86-64"]["42"] == "connect"


# --------------------------------------------------------------------------- #
# deep_inspection_node: syscall names -> findings
# --------------------------------------------------------------------------- #
class TestDeepInspectionSyscalls:
    def test_syscall_names_create_import_combo_and_info_findings(self, monkeypatch) -> None:
        result = [
            DecompiledFunction(offset="0x1", syscall="ptrace"),
            DecompiledFunction(offset="0x2", syscall="wait4"),
            DecompiledFunction(offset="0x3", syscall="execve"),
            DecompiledFunction(offset="0x4"),
        ]
        monkeypatch.setattr(nodes, "run_ghidra", lambda *a, **k: result)
        state = AgentState(file_path="x", route_flag="native")

        out = _node(nodes.deep_inspection_node)(state)

        assert out["source_code"] == result
        findings = out["findings"]
        combos = [f for f in findings if f.source == "import_combo"]
        assert [f.value for f in combos] == ["Linux Process Injection"]
        info = [f for f in findings if f.source == "syscall_stub"]
        assert len(info) == 1
        assert info[0].kind == "syscalls"
        assert info[0].value == "execve, ptrace, wait4"
        assert info[0].confidence == 0.5

    def test_existing_findings_are_preserved_and_deduplicated(self, monkeypatch) -> None:
        result = [
            DecompiledFunction(offset="0x1", syscall="ptrace"),
            DecompiledFunction(offset="0x2", syscall="wait4"),
            DecompiledFunction(offset="0x3", syscall="execve"),
        ]
        monkeypatch.setattr(nodes, "run_ghidra", lambda *a, **k: result)
        existing = Finding(source="import_combo", kind="behavior",
                           value="Linux Process Injection")
        state = AgentState(file_path="x", route_flag="native", findings=[existing])

        out = _node(nodes.deep_inspection_node)(state)

        assert out["findings"].count(existing) == 1
        assert len([f for f in out["findings"] if f.value == "Linux Process Injection"]) == 1

    def test_no_syscall_names_keeps_return_value_unchanged(self, monkeypatch) -> None:
        result = [DecompiledFunction(offset="0x1", c_code="x")]
        monkeypatch.setattr(nodes, "run_ghidra", lambda *a, **k: result)
        state = AgentState(file_path="x", route_flag="native")
        assert _node(nodes.deep_inspection_node)(state) == {"source_code": result}

    def test_dotnet_fallback_keeps_route_flag(self, monkeypatch) -> None:
        result = [DecompiledFunction(offset="0x1", syscall="connect")]
        monkeypatch.setattr(nodes, "run_ghidra", lambda *a, **k: result)
        monkeypatch.setattr(nodes, "build_dotnet_functions", lambda *a, **k: [])
        monkeypatch.setattr(nodes, "_extract_dotnet_source", lambda *a, **k: "")
        state = AgentState(file_path="x", route_flag="dotnet")

        out = _node(nodes.deep_inspection_node)(state)

        assert out["source_code"] == result
        assert out["route_flag"] == "native"
        assert any(f.source == "syscall_stub" for f in out["findings"])
