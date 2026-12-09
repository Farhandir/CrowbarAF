#!/usr/bin/env python3
"""Write a run manifest: code, tool and rule versions, settings and hardware for one run.

Run it once at the start of an evaluation run so every result can be tied to the exact
setup. No network, no API key: secrets are never written (variables whose name contains
KEY, TOKEN, SECRET, PASS or AUTH are dropped, and their presence is recorded only).

    python scripts/run_manifest.py --out runs/<run>/manifest.json --note "exe set, VM"
"""
from __future__ import annotations

import argparse
import hashlib
import inspect
import json
import os
import platform
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))

SECRET_PATTERN = re.compile(r"KEY|TOKEN|SECRET|PASS|AUTH|CREDENTIAL", re.IGNORECASE)
ENV_PREFIXES = ("CROWBAR_", "CAPA_", "GHIDRA_", "JAVA_TOOL_OPTIONS", "OLLAMA_")
VERSION_TIMEOUT = 30

# (label, command) for external tools; the first output line is kept.
TOOL_VERSION_COMMANDS = (
    ("capa", ["capa", "--version"]),
    ("floss", ["floss", "--version"]),
    ("diec", ["diec", "--version"]),
    ("upx", ["upx", "--version"]),
    ("7z", ["7z", "i"]),
    ("readelf", ["readelf", "--version"]),
    ("java", ["java", "-version"]),
    ("ilspycmd", ["ilspycmd", "--version"]),
    ("yara_cli", ["yara", "--version"]),
)

PROMPT_MODULES = ("llm_layer.summarize", "llm_layer.batch", "llm_layer.purpose", "llm_layer.c2_triage")


# JVM banner printed when JAVA_TOOL_OPTIONS is set; not a version line.
_NOISE_PREFIXES = ("Picked up ",)


def _run(cmd: list[str], cwd: Path | None = None, require_ok: bool = False) -> str | None:
    """First meaningful output line of ``cmd`` (argument list, never a shell)."""
    if shutil.which(cmd[0]) is None:
        return None
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, timeout=VERSION_TIMEOUT,
                              cwd=cwd, errors="replace")
    except (OSError, subprocess.SubprocessError):
        return None
    if require_ok and proc.returncode != 0:
        return None
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if line.strip() and not line.startswith(_NOISE_PREFIXES):
            return line.strip()[:200]
    return None


def safe_env(environ: dict[str, str] | None = None) -> dict:
    """Settings relevant to the run; secret-looking variables are reported as present only."""
    environ = dict(os.environ if environ is None else environ)
    settings: dict[str, str] = {}
    secrets_present: list[str] = []
    for name in sorted(environ):
        if not name.startswith(ENV_PREFIXES):
            continue
        if SECRET_PATTERN.search(name):
            secrets_present.append(name)
            continue
        settings[name] = environ[name]
    return {"settings": settings, "secrets_present": secrets_present}


def hash_path(path: str | None) -> dict | None:
    """SHA-256 of a file, or of a directory's files (sorted relative paths + contents)."""
    if not path:
        return None
    p = Path(path).expanduser()
    if p.is_file():
        return {"path_name": p.name, "sha256": hashlib.sha256(p.read_bytes()).hexdigest(), "files": 1}
    if p.is_dir():
        digest = hashlib.sha256()
        count = 0
        for f in sorted(x for x in p.rglob("*") if x.is_file()):
            digest.update(str(f.relative_to(p)).encode())
            digest.update(hashlib.sha256(f.read_bytes()).digest())
            count += 1
        return {"path_name": p.name, "sha256": digest.hexdigest(), "files": count}
    return {"path_name": p.name, "sha256": None, "files": 0}


def code_sha256(root: Path = REPO) -> dict:
    """Hash of the code (all ``*.py`` outside tests, caches and run outputs).

    Copies without git (e.g. the analysis VM) can be compared with the frozen commit by
    running this on both sides.
    """
    skip = {"tests", "runs", "reports", "results", "experiments", ".git", ".venv",
            "__pycache__", ".claude", "sandbox"}
    digest = hashlib.sha256()
    count = 0
    for f in sorted(root.rglob("*.py")):
        rel = f.relative_to(root)
        if any(part in skip for part in rel.parts):
            continue
        digest.update(str(rel).encode())
        digest.update(hashlib.sha256(f.read_bytes()).digest())
        count += 1
    return {"sha256": digest.hexdigest(), "files": count}


def git_info(commit_override: str = "") -> dict:
    commit = _run(["git", "rev-parse", "HEAD"], cwd=REPO, require_ok=True)
    status = None
    if commit:
        try:
            status = subprocess.run(["git", "status", "--porcelain", "--untracked-files=no"],
                                    capture_output=True, text=True, timeout=VERSION_TIMEOUT,
                                    cwd=REPO).stdout
        except (OSError, subprocess.SubprocessError):
            pass
    return {
        "commit": commit or (commit_override or None),
        "commit_source": "git" if commit else ("given" if commit_override else None),
        "describe": _run(["git", "describe", "--tags", "--always", "--dirty"], cwd=REPO,
                         require_ok=True),
        "dirty": bool(status.strip()) if status is not None else None,
        "code": code_sha256(),
    }


def ghidra_version() -> str | None:
    install = os.environ.get("GHIDRA_INSTALL_DIR", "").strip()
    props = Path(install) / "Ghidra" / "application.properties" if install else None
    if not props or not props.is_file():
        return None
    for line in props.read_text(errors="replace").splitlines():
        if line.startswith("application.version="):
            return line.split("=", 1)[1].strip()
    return None


def python_packages() -> dict:
    out: dict[str, str | None] = {}
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover
        return out
    for name in ("yara-python", "pefile", "py-tlsh", "pyghidra", "langgraph", "pydantic"):
        try:
            out[name] = version(name)
        except PackageNotFoundError:
            out[name] = None
    return out


def prompt_hashes() -> dict:
    """SHA-256 of the SYSTEM/USER prompt constants of each LLM stage."""
    import importlib

    out: dict[str, str | None] = {}
    for module_name in PROMPT_MODULES:
        try:
            module = importlib.import_module(module_name)
        except Exception:  # noqa: BLE001 - a missing optional stage must not stop the manifest
            out[module_name] = None
            continue
        text = "\n".join(str(getattr(module, n, "")) for n in ("SYSTEM", "USER"))
        out[module_name] = hashlib.sha256(text.encode()).hexdigest()
    return out


def llm_settings(environ: dict[str, str] | None = None) -> dict:
    environ = dict(os.environ if environ is None else environ)
    temperature = None
    try:
        from llm_layer.client import LLMClient

        temperature = inspect.signature(LLMClient.chat).parameters["temperature"].default
    except Exception:  # noqa: BLE001
        pass
    return {
        "provider": environ.get("CROWBAR_LLM_PROVIDER"),
        "model": environ.get("CROWBAR_LLM_MODEL"),
        "base_url": environ.get("CROWBAR_LLM_BASE_URL"),
        "temperature_default": temperature,
        "prompt_sha256": prompt_hashes(),
    }


def hardware() -> dict:
    mem_kb = None
    try:
        for line in Path("/proc/meminfo").read_text().splitlines():
            if line.startswith("MemTotal:"):
                mem_kb = int(line.split()[1])
                break
    except OSError:
        pass
    cpu = None
    try:
        for line in Path("/proc/cpuinfo").read_text().splitlines():
            if line.startswith("model name"):
                cpu = line.split(":", 1)[1].strip()
                break
    except OSError:
        pass
    return {
        "platform": platform.platform(),
        "machine": platform.machine(),
        "cpu_model": cpu,
        "cpu_count": os.cpu_count(),
        "mem_total_mb": round(mem_kb / 1024) if mem_kb else None,
    }


def build_manifest(note: str = "", commit: str = "") -> dict:
    tools = {label: _run(cmd) for label, cmd in TOOL_VERSION_COMMANDS}
    tools["ghidra"] = ghidra_version()
    return {
        "created": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "note": note,
        "git": git_info(commit),
        "python": sys.version.split()[0],
        "python_packages": python_packages(),
        "tools": tools,
        "rules": {
            "capa": hash_path(os.environ.get("CAPA_RULES")),
            "yara": hash_path(os.environ.get("CROWBAR_YARA_RULES")),
        },
        "llm": llm_settings(),
        "env": safe_env(),
        "hardware": hardware(),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Write a CrowbarAF run manifest")
    parser.add_argument("--out", required=True, help="output JSON path")
    parser.add_argument("--note", default="", help="free-text note (run name, set, machine)")
    parser.add_argument("--commit", default="",
                        help="commit of this copy when it is not a git checkout (e.g. the VM)")
    args = parser.parse_args(argv)
    manifest = build_manifest(args.note, args.commit)
    out = Path(args.out)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(manifest, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"manifest written: {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
