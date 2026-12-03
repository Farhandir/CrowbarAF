"""Small helpers shared by the analyzer modules."""

from __future__ import annotations

import os
import signal
import subprocess


def _unique(items: list[str]) -> list[str]:
    """Deduplicates while preserving order."""
    return list(dict.fromkeys(items))


def _kill_group(pgid: int) -> None:
    try:
        os.killpg(pgid, signal.SIGKILL)
    except (ProcessLookupError, PermissionError):
        pass


def run_process_group(
    cmd: list[str], *, timeout: float, env: dict[str, str] | None = None
) -> subprocess.CompletedProcess:
    """Runs ``cmd`` in its own session and kills the whole process group when it ends.

    ``subprocess.run`` only kills the direct child on timeout. Several tools leave workers
    behind: the PyGhidra launcher spawns a JVM and decompiler processes, and the PyInstaller
    builds of capa/FLOSS run the real analysis in a child of the bootloader. Orphaned (ppid 1),
    they keep using gigabytes of memory and starve the next tool. The group is also killed
    after a normal exit to reap stragglers. Output is captured as text (UTF-8, replace).
    Raises ``subprocess.TimeoutExpired`` like ``subprocess.run``; never uses a shell.
    """
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        start_new_session=True,
    )
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc.pid)
        proc.communicate()
        raise
    finally:
        _kill_group(proc.pid)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout=stdout, stderr=stderr)
