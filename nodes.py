"""LangGraph node functions and backward-compatible re-exports.

This module holds the LangGraph nodes (entry, unpack, static feature, deep inspection,
deterministic IoC extraction, LLM layer nodes, DB writer) and the routing helper.
Tool runners and parsers live in the ``analyzers`` package: ``common`` (small helpers), ``binary`` (PE/ELF static features),
``capa_floss`` (capa/FLOSS), ``triage`` (SHA-256/DIE/YARA), ``unpack`` (Python/.NET/UPX)
and ``findings`` (finding construction and verification). Names are re-exported here for
backward compatibility.
"""

from __future__ import annotations

import logging
import os
import subprocess
import tempfile
from typing import Any

import db
from analyzers.binary import (
    ELF_MAGIC,
    ENTROPY_READ_CHUNK,
    HIGH_ENTROPY_THRESHOLD,
    PE_MAGIC,
    PE_VERSION_KEYS,
    PE_VERSION_VALUE_MAX,
    READELF_TIMEOUT_SECONDS,
    RT_MANIFEST,
    TLSH_MAX_FILE_BYTES,
    TLSH_MIN_BYTES,
    _DEFAULT_SECURITY_DIRECTORY_INDEX,
    _ELF_IMPORT_TYPES,
    _EXECUTION_LEVEL_RE,
    _EXECUTION_LEVELS,
    _READELF_SECTION_RE,
    _READELF_UND_RE,
    _decode_manifest,
    _elf_section_entropy,
    _entropy_from_counts,
    _load_pe,
    _to_text,
    check_authenticode,
    compute_imphash,
    compute_tlsh,
    extract_elf_imports,
    extract_imports,
    extract_pe_manifest,
    extract_pe_version_info,
    file_range_entropy,
    is_elf,
    is_pe,
    encoded_overlay_findings,
    match_import_combos,
    parse_execution_level,
    parse_readelf_dynsyms,
    parse_readelf_sections,
    pe_metadata_findings,
    pefile,
    section_entropy,
    shannon_entropy,
    tlsh,
)
from analyzers.dotnet_functions import build_dotnet_functions
from analyzers.capa_floss import (
    CAPA_RULES_ENV,
    CAPA_TIMEOUT_SECONDS,
    FLOSS_TIMEOUT_SECONDS,
    TRIVIAL_CAPA_RULES,
    _FILE_EXT_RE,
    _IOC_PATTERNS,
    _IPV4_RE,
    _REGISTRY_RE,
    _URL_RE,
    _capa_is_trivial,
    _collect_floss_hints,
    _collect_floss_strings,
    _filter_hints_by_iocs,
    _filter_trivial_capa,
    _format_capa_entry,
    _ioc_kind,
    _is_file_scope,
    _parse_capa_address,
    _rule_match_addresses,
    extract_ghidra_hints,
    filter_iocs,
    run_capa,
    run_floss,
    run_floss_with_hints,
    summarize_capa,
)
from analyzers.common import _unique, measure, status_from_errors
from analyzers.container import (
    PARTIAL_EXTRACTION_KIND,
    Member,
    encrypted_blobs,
    extract_container,
    is_container,
    list_container,
    select_members,
)
from analyzers.findings import (
    MAX_VERIFY_VALUES,
    VERIFIABLE_IOC_KINDS,
    VERIFIABLE_SOURCES,
    _verifiable,
    build_findings,
    compute_finding_id,
    finalize_findings,
    merge_findings,
    string_in_file,
    yara_findings,
)
from analyzers.script import analyze_script_file, detect_script_type, extract_script_iocs
from analyzers.triage import (
    DIE_TIMEOUT_SECONDS,
    KNOWN_MALWARE_META_KEY,
    KNOWN_MALWARE_META_VALUE,
    SHA256_CHUNK_SIZE,
    YARA_RULES_ENV,
    _ARCH_NORMALIZE,
    _ARCH_RE,
    _normalize_arch,
    _normalize_file_type,
    _parse_die_report,
    compute_sha256,
    header_arch,
    run_die,
    run_yara,
)
from analyzers.unpack import (
    CLEAN_SUFFIX,
    DOTNET_DECOMPILE_TIMEOUT_SECONDS,
    DOTNET_TOOL_TIMEOUT_SECONDS,
    PYTHON_TOOL_TIMEOUT_SECONDS,
    UNPACKED_SUFFIX,
    UPX_TIMEOUT_SECONDS,
    _decompile_pyc,
    _extract_dotnet_source,
    _extract_python_source,
    _find_main_pyc,
    _run_tool,
    _run_upx_unpack,
    repair_upx_elf,
)
from ghidra_runner import run_ghidra
from import_combos import IMPORT_COMBO_RULES
from state import AgentState, DecompiledFunction, Finding, RouteFlag

logger = logging.getLogger(__name__)


def _env_flag(name: str) -> bool:
    return os.getenv(name, "").strip().lower() in ("1", "true", "yes", "on")


# Tool profile: "deep" (default; runs capa + FLOSS + Ghidra) or "core" (quick scan:
# skips capa, FLOSS and Ghidra). DIE, YARA, pefile/readelf, unpackers and TLSH run in
# both profiles.
TOOL_PROFILE_ENV = "CROWBAR_TOOL_PROFILE"
TOOL_PROFILES = ("core", "deep")
DEFAULT_TOOL_PROFILE = "deep"


def _with_metrics(state: AgentState, out: dict[str, Any], metrics: list[dict[str, Any]]) -> dict[str, Any]:
    """Appends this node's tool metrics to ``out`` (measurement only, never evidence)."""
    if metrics:
        out["tool_metrics"] = list(state.tool_metrics) + metrics
    return out


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError:
        return 0


def get_tool_profile() -> str:
    """Reads ``CROWBAR_TOOL_PROFILE`` (on every call): ``"core"`` | ``"deep"``.

    Empty means ``deep``. An unrecognized value (typo) falls back to ``deep`` with a
    warning, so analysis is never silently reduced.
    """
    raw = os.getenv(TOOL_PROFILE_ENV, "").strip().lower()
    if not raw:
        return DEFAULT_TOOL_PROFILE
    if raw in TOOL_PROFILES:
        return raw
    logger.warning("[tool_profile] unknown %s=%r; using '%s' (valid: %s)",
                   TOOL_PROFILE_ENV, raw, DEFAULT_TOOL_PROFILE, ", ".join(TOOL_PROFILES))
    return DEFAULT_TOOL_PROFILE


# --------------------------------------------------------------------------- #
# Helper (pure) logic: requires no external tools and is testable.
# --------------------------------------------------------------------------- #
def decide_route(
    die_info: dict[str, Any],
    yara_results: list[dict[str, Any]],
    script_type: str | None = None,
) -> RouteFlag:
    """Determines ``route_flag`` from DIE, YARA and script-detection results.

    ``die_info``: output of ``run_die`` (``packer``, ``language``, ``compiler``,
    ``detected``, etc.). An empty dict is valid and yields the ``native`` path.
    ``script_type``: output of ``detect_script_type`` (``"js"``, ``"vbs"``, ...) or ``None``.

    Order: known-malware YARA (``fast_track``) -> script -> python -> dotnet -> native.
    """
    for match in yara_results:
        meta = match.get("meta", {})
        if meta.get(KNOWN_MALWARE_META_KEY) == KNOWN_MALWARE_META_VALUE:
            return "fast_track"

    if script_type:
        return "script"

    haystack = " ".join(
        str(die_info.get(key, "")) for key in ("language", "compiler", "packer", "detected")
    ).lower()

    if "python" in haystack or "pyinstaller" in haystack:
        return "python"
    if ".net" in haystack or "dotnet" in haystack or "c#" in haystack:
        return "dotnet"
    return "native"  # default: path that checks for packers such as UPX


# --------------------------------------------------------------------------- #
# Pre-scan
# --------------------------------------------------------------------------- #
def entry_node(state: AgentState) -> dict[str, Any]:
    """Performs the SHA-256 + DIE + YARA pre-scan; sets ``sample`` and ``route_flag``."""
    logger.info("[entry_node] %s", state.file_path)

    metrics: list[dict[str, Any]] = []
    sha256 = compute_sha256(state.file_path)
    with measure("die", "main", metrics) as m:
        die_info = run_die(state.file_path)  # {} if the tool is missing/an error occurs
        if not die_info:
            m["status"] = "error"
    yara_errors: list[str] = []
    with measure("yara", "main", metrics) as m:
        yara_results = run_yara(state.file_path, errors=yara_errors)  # [] if no rules/library
        m["status"] = status_from_errors(yara_errors)

    # Script samples are recognized up front so they never reach the binary tools
    # (capa/FLOSS/pefile in static_feature_node or Ghidra in deep_inspection_node).
    script_type = detect_script_type(state.file_path, die_info)
    route = decide_route(die_info, yara_results, script_type)

    file_type = die_info.get("file_type", state.sample.file_type)
    if route == "script" and script_type:
        file_type = f"script/{script_type}"  # keep the script type for script_analysis_node

    # If DIE gave no information, SampleInfo defaults ("unknown") are kept
    updated_sample = state.sample.model_copy(
        update={
            "sha256": sha256 or state.sample.sha256,
            "file_type": file_type,
            # The PE/ELF header is authoritative; DIE often reports no architecture.
            "arch": header_arch(state.file_path) or die_info.get("arch", state.sample.arch),
            "packer": die_info.get("packer", state.sample.packer),
            "route": route,
            "size_bytes": _file_size(state.file_path) or state.sample.size_bytes,
        }
    )

    result: dict[str, Any] = {
        "sample": updated_sample,
        "route_flag": route,
        "yara_results": yara_results,
        # fast_track skips static_feature_node; YARA evidence should still reach findings
        "findings": merge_findings(state.findings, yara_findings(yara_results)),
    }
    if yara_errors:
        result["tool_errors"] = list(state.tool_errors) + yara_errors
    return _with_metrics(state, result, metrics)


# --------------------------------------------------------------------------- #
# Script analysis (tool-free; script text never reaches source_code/the LLM)
# --------------------------------------------------------------------------- #
SCRIPT_FILE_TYPE_PREFIX = "script/"


def script_analysis_node(state: AgentState) -> dict[str, Any]:
    """Analyzes script samples (JS/VBS/PS1/HTA/WSF/BAT/LNK) statically, without executing them.

    Returns ``{}`` if the route is not ``script`` or the script type cannot be
    determined. URL/IP values are also added to ``extracted_strings`` so
    ``ioc_extractor_node`` picks them up. The script text is never written to
    ``source_code``: it must not be sent to the LLM. Runs regardless of
    ``CROWBAR_TOOL_PROFILE`` (it is cheap and tool-free).
    """
    logger.info("[script_analysis_node]")
    if state.route_flag != "script":
        return {}

    # entry_node stores the detected type as sample.file_type ("script/js"); fall back to
    # content/extension detection if the state came from somewhere else (e.g. split mode).
    file_type = state.sample.file_type or ""
    if file_type.startswith(SCRIPT_FILE_TYPE_PREFIX):
        script_type = file_type[len(SCRIPT_FILE_TYPE_PREFIX):]
    else:
        script_type = ""
    if not script_type:
        script_type = detect_script_type(state.file_path) or ""
    if not script_type:
        logger.warning("[script_analysis_node] script type unknown for %s", state.file_path)
        return {}

    metrics: list[dict[str, Any]] = []
    with measure("script", "main", metrics):
        findings = analyze_script_file(state.file_path, script_type)  # source="script"
    logger.info("[script_analysis_node] type=%s findings=%d", script_type, len(findings))

    # Domains and combos stay findings-only; URL/IP values feed ioc_extractor_node.
    script_iocs = [f.value for f in findings if f.kind in ("url", "ip")]
    extracted_strings = _unique([*state.extracted_strings, *script_iocs])

    return _with_metrics(state, {
        "findings": finalize_findings(merge_findings(state.findings, findings), state.file_path, set()),
        "extracted_strings": extracted_strings,
    }, metrics)


# --------------------------------------------------------------------------- #
# Unpack nodes
# --------------------------------------------------------------------------- #
def unpack_python_node(state: AgentState) -> dict[str, Any]:
    """pyinstxtractor + pycdc/decompyle3: extracts Python source from a PyInstaller exe.

    Returns ``{}`` if the route is not ``python``. If any step fails (tool missing,
    timeout, no source produced) it returns ``{"route_flag": "native"}`` so that
    ``deep_inspection_node`` can run Ghidra (native fallback).
    """
    logger.info("[unpack_python_node]")
    if state.sample.route != "python":
        return {}

    code = _extract_python_source(state.file_path)
    if not code.strip():
        logger.warning("[unpack_python_node] could not extract source; native fallback")
        return {"route_flag": "native"}
    func = DecompiledFunction(offset="", name="main_script", priority=10, c_code=code)
    return {"source_code": [func]}


def unpack_dotnet_node(state: AgentState) -> dict[str, Any]:
    """No-op placeholder: .NET decompilation is deferred to ``deep_inspection_node``.

    Per-method source needs capa hints and findings, which only exist after
    ``static_feature_node``.  Returns ``{}`` for the ``dotnet`` route (and for every
    other route) without running any tool.
    """
    logger.info("[unpack_dotnet_node]")
    if state.sample.route != "dotnet":
        return {}
    logger.info("[unpack_dotnet_node] decompile is deferred to deep_inspection_node")
    return {}


def unpack_native_node(state: AgentState) -> dict[str, Any]:
    """Unpacks UPX-packed samples; updates ``file_path`` for subsequent nodes.

    Does nothing (``{}``) if the packer is not UPX. If unpacking fails (tool missing,
    timeout, corrupt header) it does not crash; the original file is used.
    ``sample.sha256`` keeps the identity of the original file (this node does not touch it).
    A failed attempt is retried once on a repaired copy (appended data, altered magic,
    zeroed sizes) in a temporary directory; the original sample is never modified.
    """
    logger.info("[unpack_native_node]")

    if "upx" not in state.sample.packer.lower():
        return {}

    metrics: list[dict[str, Any]] = []
    with measure("upx", "main", metrics) as m:
        out = _unpack_upx(state)
        if not out:
            m["status"] = "error"
    return _with_metrics(state, out, metrics)


def _unpack_upx(state: AgentState) -> dict[str, Any]:
    unpacked_path = state.file_path + UNPACKED_SUFFIX
    if _run_upx_unpack(state.file_path, unpacked_path):
        logger.info("[unpack_native_node] UPX unpacked: %s", unpacked_path)
        return {"file_path": unpacked_path}

    # upx -d failed: the file may be tampered with. Repair a copy and retry.
    try:
        with tempfile.TemporaryDirectory() as tmpdir:
            repaired_path = os.path.join(tmpdir, "repaired")
            fixes = repair_upx_elf(state.file_path, repaired_path)
            if fixes and _run_upx_unpack(repaired_path, unpacked_path):
                logger.info(
                    "[unpack_native_node] UPX unpacked after repair (%s): %s", "; ".join(fixes), unpacked_path
                )
                finding = Finding(
                    source="unpack",
                    kind="upx_tampered",
                    value="; ".join(fixes),
                    confidence=0.5,
                )
                return {
                    "file_path": unpacked_path,
                    "findings": merge_findings(state.findings, [finding]),
                }
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        logger.warning("[unpack_native_node] UPX repair attempt failed: %s: %s", type(exc).__name__, exc)
    return {}


# --------------------------------------------------------------------------- #
# Static analysis
# --------------------------------------------------------------------------- #
def static_feature_node(state: AgentState) -> dict[str, Any]:
    """FLOSS + capa + pefile (imports/entropy); collects all findings under ``findings``."""
    profile = get_tool_profile()
    logger.info("[static_feature_node] profile=%s", profile)

    metrics: list[dict[str, Any]] = []
    if profile == "core":
        # Quick scan: heavy tools (FLOSS, capa) are not run at all; treat as empty results.
        floss_iocs, floss_hints = [], []
        capabilities, ghidra_hints = {}, []
    else:
        with measure("floss", "main", metrics):
            floss_iocs, floss_hints = run_floss_with_hints(state.file_path)  # on error: ([], [])
        # On error/timeout: ({"error": ...}, [])
        with measure("capa", "main", metrics) as m:
            capabilities, ghidra_hints = run_capa(state.file_path)
            m["status"] = status_from_errors(
                [capabilities["error"]] if isinstance(capabilities, dict) and capabilities.get("error") else []
            )
        capabilities, ghidra_hints = _filter_trivial_capa(capabilities, ghidra_hints)

    with measure("pe_static", "main", metrics):
        # The raw import list does NOT go into findings (noise); it is used only for combo matching and imphash.
        imports = extract_imports(state.file_path)  # PE: pefile, ELF: readelf; otherwise []
        imphash = compute_imphash(state.file_path, imports)  # PE: pefile imphash, ELF: MD5(imports); else ""
        tlsh_hash = compute_tlsh(state.file_path)  # library missing / file < 50 bytes -> ""
        entropy = section_entropy(state.file_path)  # PE: pefile, ELF: readelf -S; otherwise {}
        entropy_source = "elf_entropy" if is_elf(state.file_path) else "pefile_entropy"
        combos = match_import_combos(imports)

        # PE metadata: the file is loaded once, and the same object is given to all three helpers
        pe = _load_pe(state.file_path)
        pe_metadata: list[Finding] = []
        try:
            pe_metadata = pe_metadata_findings(pe)
            pe_metadata += encoded_overlay_findings(pe)
        except Exception as exc:  # noqa: BLE001 - a metadata error must not bring down the rest of the analysis
            logger.warning("[static_feature_node] could not read PE metadata: %s: %s", type(exc).__name__, exc)
        finally:
            if pe is not None:
                pe.close()

    # Add to existing values, deduplicate
    extracted_strings = _unique([*state.extracted_strings, *floss_iocs])

    new_findings = build_findings(
        yara_results=state.yara_results,
        capabilities=capabilities,
        ghidra_hints=ghidra_hints,
        import_combos=combos,
        entropy=entropy,
        ioc_strings=extracted_strings,
        imphash=imphash,
        entropy_source=entropy_source,
        pe_metadata=pe_metadata,
        tlsh_hash=tlsh_hash,
    )

    result: dict[str, Any] = {
        "extracted_strings": extracted_strings,
        "capabilities": capabilities,
        "ghidra_hints": ghidra_hints,
        "floss_hints": floss_hints,
        # identity + existence check: FLOSS decoded/stack/tight values (floss_hints) are excluded
        "findings": finalize_findings(
            merge_findings(state.findings, new_findings),
            state.file_path,
            {h["value"] for h in floss_hints if isinstance(h, dict) and isinstance(h.get("value"), str)},
        ),
    }
    capa_error = capabilities.get("error") if isinstance(capabilities, dict) else None
    if capa_error:
        result["tool_errors"] = list(state.tool_errors) + [f"capa: {capa_error}"]
    return _with_metrics(state, result, metrics)


def _syscall_findings(result):
    """Findings derived from detected syscall stubs (empty when there are none)."""
    names = sorted({f.syscall for f in result if f.syscall})
    if not names:
        return []
    findings = [
        Finding(source="import_combo", kind="behavior", value=rule)
        for rule in match_import_combos(names)
    ]
    findings.append(Finding(
        source="syscall_stub", kind="syscalls", value=", ".join(names), confidence=0.5,
    ))
    return findings


def deep_inspection_node(state: AgentState) -> dict[str, Any]:
    """Deep inspection: per-method .NET source or Ghidra (headless) decompilation.

    For the ``dotnet`` route the per-method builder gets capa hints and findings from
    ``static_feature_node``; if it is unusable, whole-assembly ILSpy output is used, and
    finally Ghidra runs as the native fallback.

    capa hints and ``state.findings`` (import combos etc.) are passed to Ghidra for
    priority scoring. On error/timeout ``run_ghidra`` returns ``[]``.

    Ghidra guard: if the unpack nodes already produced source code
    (``source_code`` is non-empty) or the route is not ``native``, Ghidra is not run,
    so Python/C# source is not overwritten by decompile output.
    """
    logger.info("[deep_inspection_node]")
    if get_tool_profile() == "core":
        logger.info("[deep_inspection_node] skipped (%s=core: Ghidra is not run)", TOOL_PROFILE_ENV)
        return {}
    metrics: list[dict[str, Any]] = []
    return _with_metrics(state, _deep_inspection(state, metrics), metrics)


def _deep_inspection(state: AgentState, metrics: list[dict[str, Any]]) -> dict[str, Any]:
    if state.route_flag == "dotnet" and not state.source_code:
        with measure("dotnet", "main", metrics) as m:
            funcs = build_dotnet_functions(state.file_path, state.ghidra_hints, state.findings)
            code = "" if funcs else _extract_dotnet_source(state.file_path)
            if not funcs and not code.strip():
                m["status"] = "error"
        if funcs:
            return {"source_code": funcs}

        if code.strip():
            func = DecompiledFunction(
                offset="",
                name="dotnet_source",
                priority=10,
                c_code=code,
                decompile_warnings=["dotnet: per-method split unavailable; whole-assembly source"],
            )
            return {"source_code": [func]}

        logger.warning("[deep_inspection_node] .NET source unavailable; native Ghidra fallback")
        ghidra_errors: list[str] = []
        stats: dict[str, Any] = {}
        with measure("ghidra", "main", metrics) as m:
            result = run_ghidra(state.file_path, state.ghidra_hints, state.findings,
                                decoded_hints=list(getattr(state, "floss_hints", []) or []),
                                errors=ghidra_errors, stats=stats)
            m["status"] = status_from_errors(ghidra_errors)
        out: dict[str, Any] = {"source_code": result, "route_flag": "native"}
        if stats.get("program_functions", 0) > 0:
            out["program_functions"] = stats["program_functions"]
        if stats.get("author_symbols"):
            out["author_symbols"] = {"": stats["author_symbols"]}
        new_findings = _syscall_findings(result)
        if new_findings:
            out["findings"] = merge_findings(state.findings, new_findings)
        dotnet_error = (
            "dotnet: source extraction failed; native Ghidra output of a .NET file is unreliable"
        )
        out["tool_errors"] = list(state.tool_errors) + [dotnet_error] + ghidra_errors
        return out

    if state.source_code or state.route_flag != "native":
        logger.info(
            "[deep_inspection_node] skipped (source_code=%d, route_flag=%s)",
            len(state.source_code),
            state.route_flag,
        )
        return {}

    ghidra_errors = []
    stats: dict[str, Any] = {}
    with measure("ghidra", "main", metrics) as m:
        result = run_ghidra(state.file_path, state.ghidra_hints, state.findings,
                            decoded_hints=list(getattr(state, "floss_hints", []) or []),
                            errors=ghidra_errors, stats=stats)
        m["status"] = status_from_errors(ghidra_errors)
    out = {"source_code": result}
    if stats.get("program_functions", 0) > 0:
        out["program_functions"] = stats["program_functions"]
    if stats.get("author_symbols"):
        out["author_symbols"] = {"": stats["author_symbols"]}
    new_findings = _syscall_findings(result)
    if new_findings:
        out["findings"] = merge_findings(state.findings, new_findings)
    if ghidra_errors:
        out["tool_errors"] = list(state.tool_errors) + ghidra_errors
    return out


# --------------------------------------------------------------------------- #
# Container (installer/archive) members: static analysis inside the same run
# --------------------------------------------------------------------------- #
CONTAINER_MAX_ANALYZED = int(os.environ.get("CROWBAR_CONTAINER_MAX_ANALYZED", "4"))


def _prefix_member_offsets(member_name: str, values: list[str]) -> list[str]:
    """Prefixes offset-like entries (``0x...``) with the member name."""
    return [
        f"{member_name}!{value}" if isinstance(value, str) and value.startswith("0x") else value
        for value in values
    ]


def _attribute_member_functions(
    functions: list[DecompiledFunction], member_name: str
) -> list[DecompiledFunction]:
    """Tags Ghidra output with the member name so offsets stay unique across members."""
    out: list[DecompiledFunction] = []
    for fn in functions:
        update: dict[str, Any] = {
            "callees": _prefix_member_offsets(member_name, list(fn.callees)),
            "xrefs": _prefix_member_offsets(member_name, list(fn.xrefs)),
        }
        if fn.offset:
            update["offset"] = f"{member_name}!{fn.offset}"
        if fn.name:
            update["name"] = f"{member_name}!{fn.name}"
        out.append(fn.model_copy(update=update))
    return out


def _attribute_member_findings(findings: list[Finding], member_name: str) -> list[Finding]:
    """Tags findings with the member name; member addresses get the same prefix as functions."""
    out: list[Finding] = []
    for finding in findings:
        update: dict[str, Any] = {"member": member_name}
        if finding.address:
            update["address"] = f"{member_name}!{finding.address}"
        out.append(finding.model_copy(update=update))
    return out


def _member_tool_error(tool: str, member_name: str, message: str) -> str:
    """Adds the member name to a tool error already prefixed with ``"<tool>: "``."""
    prefix = f"{tool}: "
    body = message[len(prefix):] if message.startswith(prefix) else message
    return f"{prefix}{member_name}: {body}"


def _member_note(member: Member, analyzed_names: set[str], encrypted_names: set[str]) -> str:
    """One-line explanation for the report (why a member was or was not analyzed)."""
    if member.name in encrypted_names:
        return "encrypted blob, not analyzable statically"
    if member.kind in ("pe", "elf"):
        if member.name in analyzed_names:
            return "analyzed: yara, floss, capa, ghidra"
        if member.runtime:
            return "runtime library (ordered last)"
        return "yara only"
    if member.kind == "script":
        return "script, not analyzed"
    return "data"


def _analyze_container(
    state: AgentState, out: dict[str, Any], errors: list[str], metrics: list[dict[str, Any]]
) -> None:
    """Fills ``out`` with member findings/functions; returns early for non-container samples."""
    if get_tool_profile() == "core" or state.route_flag != "native":
        return

    listing = list_container(state.file_path)
    if not is_container(listing):
        return

    # From here on the sample is a container: keep a partial result in ``out`` so an
    # unexpected error still returns the state that was already collected.
    out["findings"] = list(state.findings)
    out["source_code"] = list(state.source_code)
    out["container_members"] = []

    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmpdir:
        extract_notes: list[str] = []
        with measure("container_extract", "main", metrics) as m:
            members, extract_errors = extract_container(
                state.file_path, os.path.join(tmpdir, "members"), listing, notes=extract_notes
            )
            m["status"] = status_from_errors(extract_errors)
        errors.extend(extract_errors)

        analyzed = select_members(members, CONTAINER_MAX_ANALYZED)
        analyzed_names = {member.name for member in analyzed}
        encrypted = encrypted_blobs(members)
        encrypted_names = {member.name for member in encrypted}

        member_findings: list[Finding] = []
        member_functions: list[DecompiledFunction] = []
        member_program_functions = 0
        author_symbols = dict(state.author_symbols)

        # YARA runs on every executable member, including those beyond the analysis cap.
        for member in members:
            if member.kind not in ("pe", "elf"):
                continue
            yara_errors: list[str] = []
            with measure("yara", member.name, metrics) as m:
                matches = run_yara(member.path, errors=yara_errors)
                m["status"] = status_from_errors(yara_errors)
            errors.extend(_member_tool_error("yara", member.name, m) for m in yara_errors)
            member_findings.extend(finalize_findings(
                _attribute_member_findings(yara_findings(matches), member.name), member.path
            ))

        for member in analyzed:
            with measure("floss", member.name, metrics):
                floss_iocs, floss_hints = run_floss_with_hints(member.path)
            with measure("capa", member.name, metrics) as m:
                capabilities, capa_hints = run_capa(member.path)
                m["status"] = status_from_errors(
                    [capabilities["error"]] if isinstance(capabilities, dict) and capabilities.get("error") else []
                )
            capabilities, capa_hints = _filter_trivial_capa(capabilities, capa_hints)
            imports = extract_imports(member.path)
            import_combos = match_import_combos(imports)

            # YARA findings for this member were already added above.
            findings_for_member = build_findings(
                yara_results=[],
                capabilities=capabilities,
                ghidra_hints=capa_hints,
                import_combos=import_combos,
                entropy={},
                ioc_strings=floss_iocs,
            )
            dynamic_values = {
                hint["value"] for hint in floss_hints
                if isinstance(hint, dict) and isinstance(hint.get("value"), str)
            }
            # Text IoCs are verified against the MEMBER bytes, not the container.
            findings_for_member = finalize_findings(
                findings_for_member, member.path, dynamic_values
            )

            ghidra_errors: list[str] = []
            stats: dict[str, Any] = {}
            with measure("ghidra", member.name, metrics) as m:
                functions = run_ghidra(
                    member.path,
                    capa_hints,
                    findings_for_member,
                    decoded_hints=floss_hints,
                    errors=ghidra_errors,
                    stats=stats,
                )
                m["status"] = status_from_errors(ghidra_errors)
            member_program_functions += int(stats.get("program_functions", 0) or 0)
            if stats.get("author_symbols"):
                author_symbols[member.name] = stats["author_symbols"]
            functions = _attribute_member_functions(functions, member.name)

            # Hints stay member-local; attribution (member name on every finding/address)
            # happens only now, so finding IDs are recomputed for the prefixed address.
            attributed = _attribute_member_findings(findings_for_member, member.name)
            attributed.extend(_attribute_member_findings(_syscall_findings(functions), member.name))
            member_findings.extend(finalize_findings(attributed, member.path, dynamic_values))
            member_functions.extend(functions)

            capa_error = capabilities.get("error") if isinstance(capabilities, dict) else None
            if capa_error:
                errors.append(_member_tool_error("capa", member.name, str(capa_error)))
            errors.extend(
                _member_tool_error("ghidra", member.name, message) for message in ghidra_errors
            )

        # High-entropy data blobs explain why a container payload could not be analyzed;
        # they are context, never evidence (confidence 0.0).
        encrypted_findings = [
            Finding(
                source="container",
                kind="encrypted_payload",
                value=f"{m.name} ({m.size} bytes, entropy {m.entropy:.2f})",
                member=m.name,
                confidence=0.0,
            )
            for m in encrypted
        ]
        # Partial extraction (archive over the limits) is a scope note, not a tool failure.
        encrypted_findings.extend(
            Finding(source="container", kind=PARTIAL_EXTRACTION_KIND, value=note, confidence=0.0)
            for note in extract_notes
        )
        member_findings.extend(finalize_findings(encrypted_findings, state.file_path))

        out["source_code"] = [*state.source_code, *member_functions]
        out["findings"] = merge_findings(state.findings, member_findings)
        out["container_members"] = [
            {
                "name": member.name,
                "size": member.size,
                "kind": member.kind,
                "sha256": member.sha256,
                "entropy": member.entropy,
                "runtime": member.runtime,
                "analyzed": member.name in analyzed_names,
                "note": _member_note(member, analyzed_names, encrypted_names),
            }
            for member in members
        ]
        if author_symbols:
            out["author_symbols"] = author_symbols
        total_program_functions = (state.program_functions or 0) + member_program_functions
        if total_program_functions > 0:
            out["program_functions"] = total_program_functions


def container_node(state: AgentState) -> dict[str, Any]:
    """Detects an installer/archive container and statically analyzes its members.

    The sample itself is never executed; 7-Zip only extracts the members into a temporary
    directory that is always removed. Members are analyzed with the same tools as a normal
    sample (YARA on every PE/ELF member; FLOSS/capa/Ghidra on the selected ones) and the
    results join the same state: one analysis, one verdict. Member findings/functions keep
    the member name (``"<member>!0x401000"``) so attribution is unambiguous.

    Returns ``{}`` for the core profile, non-native routes and non-container files.
    Never raises: unexpected errors are reported as ``"container: <Type>: <msg>"``.
    """
    logger.info("[container_node]")
    out: dict[str, Any] = {}
    errors: list[str] = []
    metrics: list[dict[str, Any]] = []
    try:
        _analyze_container(state, out, errors, metrics)
    except Exception as exc:  # noqa: BLE001 - an unexpected error must not bring down the analysis
        logger.warning("[container_node] unexpected error: %s: %s", type(exc).__name__, exc)
        errors.append(f"container: {type(exc).__name__}: {exc}")
    if errors:
        out["tool_errors"] = list(state.tool_errors) + errors
    return _with_metrics(state, out, metrics)


# --------------------------------------------------------------------------- #
# Deterministic IoC extraction
# --------------------------------------------------------------------------- #
def ioc_extractor_node(state: AgentState) -> dict[str, Any]:
    """Extracts IoCs (IP, URL, domain, ...) from FLOSS strings, deterministically.

    The LLM is not used for IoC extraction; ``filter_iocs`` decides.
    """
    logger.info("[ioc_extractor_node]")
    # IoC extraction is deterministic (filter_iocs); it is not left to the LLM.
    iocs = dict(state.iocs)
    iocs.setdefault("ioc", _unique([s for s in state.extracted_strings if filter_iocs([s])]))
    return {"iocs": iocs}


ai_extractor_agent = ioc_extractor_node  # backward-compatible name


# --------------------------------------------------------------------------- #
# LLM layer nodes (provider-agnostic: Ollama / vLLM / OpenAI-compatible)
# --------------------------------------------------------------------------- #
def ai_reverser_agent(state: AgentState) -> dict[str, Any]:
    """Reads decompiled code and determines intent (LLM layer).

    With ``CROWBAR_SKIP_LLM=1`` (or ``main.py --no-llm``) no LLM client is
    created; an offline VM produces deterministic state.
    """
    logger.info("[ai_reverser_agent]")
    if _env_flag("CROWBAR_SKIP_LLM"):
        logger.info("[ai_reverser_agent] skipped (CROWBAR_SKIP_LLM=1)")
        return {}
    from llm_layer.nodes import run_reverser
    return run_reverser(state)


def ai_supervisor_agent(state: AgentState) -> dict[str, Any]:
    """Combines all data and produces the final JSON/Markdown report."""
    logger.info("[ai_supervisor_agent]")
    from llm_layer.nodes import run_supervisor
    return run_supervisor(state)


# --------------------------------------------------------------------------- #
# Persistence
# --------------------------------------------------------------------------- #
def db_writer_node(state: AgentState) -> dict[str, Any]:
    """Writes analysis results to SQLite (samples, findings, functions, calls, llm_claims).

    If ``sample.sha256`` is empty (file could not be read), nothing is written. Database
    errors do not crash the flow; they are logged. State is not modified (``{}``).
    """
    logger.info("[db_writer_node]")
    if _env_flag("CROWBAR_SKIP_DB"):
        logger.info("[db_writer_node] skipped (CROWBAR_SKIP_DB=1)")
        return {}
    sha256 = state.sample.sha256
    if not sha256:
        logger.warning("[db_writer_node] sha256 is empty; not written to the database")
        return {}

    try:
        # init_db -> sample -> findings -> functions/calls (including llm_summary)
        # -> llm_claims (report and/or verdict); shared with split mode (host_analyze --db).
        db.save_analysis(state)
    except Exception as exc:  # noqa: BLE001 - a persistence error must not bring down the analysis result
        logger.error("[db_writer_node] database error: %s: %s", type(exc).__name__, exc)
    return {}
