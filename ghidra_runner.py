"""Ghidra analyzeHeadless orchestrator (Python 3.12).

Runs the ``export_functions.py`` script (PyGhidra / Python 3) with analyzeHeadless.
The script scores all functions in the file, decompiles the highest-scoring ones,
and returns the result as a list of ``DecompiledFunction``.
"""

from __future__ import annotations

import json
import logging
import os
import re
import shutil
import subprocess
import sys
import tempfile
from typing import Any

from pydantic import BaseModel, ValidationError

from analyzers.common import run_process_group as _run_process_group
from import_combos import combo_api_map
from state import DecompiledFunction
from syscall_tables import SYSCALL_TABLES

logger = logging.getLogger(__name__)

GHIDRA_TIMEOUT_SECONDS = int(os.environ.get("CROWBAR_GHIDRA_TIMEOUT", "600"))
# JVM max heap for Ghidra (e.g. "5g"). PyGhidra does not pass -Xmx, so the JVM default
# (~1/4 of RAM) applies and large Go/Rust binaries hit OutOfMemoryError. Empty = JVM default.
GHIDRA_MAXMEM = os.environ.get("CROWBAR_GHIDRA_MAXMEM", "").strip()
_MAXMEM_RE = re.compile(r"^\d+[kKmMgG]$")
GHIDRA_PROJECT_NAME = "TempGhidraProject"
SCRIPT_NAME = "export_functions.py"
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))


def _find_analyze_headless() -> str | None:
    """Searches PATH and GHIDRA_INSTALL_DIR for the analyzeHeadless(.bat) executable."""
    exe = "analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless"

    found = shutil.which(exe)
    if found:
        return found

    install_dir = os.environ.get("GHIDRA_INSTALL_DIR")
    if install_dir:
        candidate = os.path.join(install_dir, "support", exe)
        if os.path.isfile(candidate):
            return candidate
    return None


def _ghidra_env(maxmem: str | None = None) -> dict[str, str] | None:
    """Return a subprocess env with -Xmx in JAVA_TOOL_OPTIONS, or None to inherit."""
    maxmem = GHIDRA_MAXMEM if maxmem is None else maxmem.strip()
    if not maxmem:
        return None
    if not _MAXMEM_RE.match(maxmem):
        logger.warning("[run_ghidra] ignoring invalid CROWBAR_GHIDRA_MAXMEM=%r (expected e.g. 5g)",
                       maxmem)
        return None
    env = dict(os.environ)
    opts = re.sub(r"-Xmx\S+", "", env.get("JAVA_TOOL_OPTIONS", "")).split()
    env["JAVA_TOOL_OPTIONS"] = " ".join([*opts, f"-Xmx{maxmem}"])
    return env


def _finding_to_dict(finding: BaseModel | dict[str, Any]) -> dict[str, Any]:
    return finding.model_dump() if isinstance(finding, BaseModel) else dict(finding)


def _install_dir_from(analyze_headless: str) -> str | None:
    """Finds the Ghidra installation directory from the analyzeHeadless path (or env)."""
    env = os.environ.get("GHIDRA_INSTALL_DIR")
    if env:
        return env
    support = os.path.dirname(os.path.abspath(analyze_headless))
    cand = os.path.dirname(support)
    return cand if os.path.isdir(os.path.join(cand, "Ghidra")) else None


def _pyghidra_launcher(install_dir: str | None) -> str | None:
    """Returns the PyGhidra headless launcher (if present).

    export_functions.py is PyGhidra (Python 3), so it does not work with plain analyzeHeadless;
    the launcher starts AnalyzeHeadless with PyGhidra via -H.
    """
    if not install_dir:
        return None
    path = os.path.join(install_dir, "Ghidra", "Features", "PyGhidra",
                        "support", "pyghidra_launcher.py")
    return path if os.path.isfile(path) else None


def _append_error(errors: list[str] | None, message: str) -> None:
    """Records a Ghidra failure for the pipeline (``state.tool_errors``)."""
    if errors is not None:
        errors.append(f"ghidra: {message}")




def _add_program_functions(stats: dict[str, Any] | None, out_json_path: str) -> None:
    """Adds ``program_functions`` from ``<out_json_path>.meta.json`` to ``stats``.

    A missing, malformed or non-integer value leaves ``stats`` unchanged. The meta file is
    written next to out.json by the Ghidra script; out.json itself keeps its list format.
    """
    if stats is None:
        return
    try:
        with open(out_json_path + ".meta.json", "r", encoding="utf-8") as fh:
            meta = json.load(fh)
    except (OSError, ValueError, TypeError):
        return
    if not isinstance(meta, dict):
        return
    symbols = meta.get("author_symbols")
    if isinstance(symbols, dict):
        stats["author_symbols"] = {str(k): str(v) for k, v in symbols.items()}
    value = meta.get("program_functions")
    if not isinstance(value, int) or isinstance(value, bool):
        return
    current = stats.get("program_functions", 0)
    if not isinstance(current, int) or isinstance(current, bool):
        current = 0
    stats["program_functions"] = current + value


def run_ghidra(
    file_path: str,
    hints: list[dict[str, Any]],
    findings: list[BaseModel | dict[str, Any]] | None = None,
    decoded_hints: list[dict[str, Any]] | None = None,
    errors: list[str] | None = None,
    stats: dict[str, Any] | None = None,
) -> list[DecompiledFunction]:
    """Analyzes the target file with Ghidra; decompiles priority functions.

    ``hints``: capa address hints (``[{"offset", "rule"}]``).
    ``findings``: ``state.findings``; the script uses it to reflect ``import_combo`` findings
    in function priority.
    ``decoded_hints``: FLOSS ``decoded_at``/``function`` metadata; used to bind decoded-only
    strings to functions.
    ``errors``: when a list, a ``"ghidra: ..."`` message is appended on every failure
    (missing analyzeHeadless, timeout, non-zero exit, missing/invalid out.json, unexpected
    exception) so the caller can record that Ghidra evidence is missing.
    ``stats``: when a dict, a valid ``<out>.meta.json`` adds the real program function count
    to ``stats["program_functions"]`` (starting from 0). Missing/invalid metadata is ignored.

    Ghidra is run even if ``hints`` and ``findings`` are empty; the script scans all
    functions and performs its own prioritization. It does not crash on error, timeout or
    when Ghidra is not found; it returns ``[]``.
    """
    # Managed manually instead of using a TemporaryDirectory context manager: cleanup is
    # guaranteed in finally, and locked files on Windows do not cause a crash.
    temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    try:
        analyze_headless = _find_analyze_headless()
        if analyze_headless is None:
            message = "analyzeHeadless not found (check PATH or GHIDRA_INSTALL_DIR)"
            logger.error("[run_ghidra] %s", message)
            _append_error(errors, message)
            return []

        temp_dir = temp.name
        input_json_path = os.path.join(temp_dir, "ghidra_input.json")
        out_json_path = os.path.join(temp_dir, "out.json")

        payload = {
            "hints": hints,
            "findings": [_finding_to_dict(f) for f in findings or []],
            # FLOSS decoded/tight string -> function metadata (Ghidra xref)
            "decoded_hints": decoded_hints or [],
            # import_combo finding -> API names (so the script does not have to know the rules)
            "combo_apis": combo_api_map(),
            # per-ABI syscall number tables (int keys become strings in JSON; expected)
            "syscall_tables": SYSCALL_TABLES,
        }
        with open(input_json_path, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, ensure_ascii=True)

        analyze_args = [
            temp_dir,
            GHIDRA_PROJECT_NAME,
            "-import",
            file_path,
            # Required because the script is not in Ghidra's default script directories
            "-scriptPath",
            SCRIPT_DIR,
            "-postScript",
            SCRIPT_NAME,
            input_json_path,
            out_json_path,
            "-deleteProject",
        ]
        install_dir = _install_dir_from(analyze_headless)
        launcher = _pyghidra_launcher(install_dir)
        if launcher:
            # export_functions.py is PyGhidra (Python 3): start AnalyzeHeadless with PyGhidra
            cmd = [sys.executable, launcher, str(install_dir), "-H", "--console", *analyze_args]
        else:
            logger.warning(
                "[run_ghidra] PyGhidra launcher not found; trying plain analyzeHeadless "
                "(the PyGhidra script may not work)"
            )
            cmd = [analyze_headless, *analyze_args]

        proc = _run_process_group(cmd, timeout=GHIDRA_TIMEOUT_SECONDS, env=_ghidra_env())
        if proc.returncode != 0:
            tail = (proc.stderr.strip() or proc.stdout.strip() or "no output")[-500:]
            logger.error(
                "[run_ghidra] analyzeHeadless exited with code %s: %s", proc.returncode, tail
            )
            _append_error(errors, f"analyzeHeadless exited with code {proc.returncode}: {tail}")
            return []

        if not os.path.isfile(out_json_path):
            # analyzeHeadless exits 0 even when the post-script fails; keep the tail for diagnosis.
            output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
            detail_lines = [ln.strip() for ln in output.splitlines()
                            if re.search(r"Exception|Error|ERROR|SEVERE", ln)
                            and not ln.lstrip().startswith("at ")]
            detail = " | ".join(detail_lines[:12])[:1500] or output[-800:] or "no output"
            logger.error("[run_ghidra] Ghidra did not produce an output file (out.json): %s", detail)
            _append_error(errors, f"Ghidra did not produce an output file (out.json): {detail}")
            return []

        with open(out_json_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        if not isinstance(raw, list):
            logger.error("[run_ghidra] out.json has an unexpected structure (not a list)")
            _append_error(errors, "out.json has an unexpected structure (not a list)")
            return []

        _add_program_functions(stats, out_json_path)

        functions: list[DecompiledFunction] = []
        for item in raw:
            try:
                functions.append(DecompiledFunction(**item))
            except (ValidationError, TypeError) as exc:
                logger.warning("[run_ghidra] skipped invalid function record: %s", exc)
        return functions

    except subprocess.TimeoutExpired:
        message = f"Ghidra did not finish within {GHIDRA_TIMEOUT_SECONDS} seconds (timeout)"
        logger.error("[run_ghidra] %s", message)
        _append_error(errors, message)
    except FileNotFoundError as exc:
        message = f"analyzeHeadless or the target file was not found: {exc}"
        logger.error("[run_ghidra] %s", message)
        _append_error(errors, message)
    except json.JSONDecodeError as exc:
        message = f"could not parse out.json: {exc}"
        logger.error("[run_ghidra] %s", message)
        _append_error(errors, message)
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        message = f"unexpected error: {type(exc).__name__}: {exc}"
        logger.error("[run_ghidra] %s", message)
        _append_error(errors, message)
    finally:
        temp.cleanup()  # the temp folder + ghidra_input.json/out.json are always deleted

    return []
