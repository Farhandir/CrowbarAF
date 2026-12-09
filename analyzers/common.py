"""Small helpers shared by the analyzer modules."""

from __future__ import annotations

import os
import resource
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


def _address_space_limiter(max_memory_mb: int):
    """Returns a ``preexec_fn`` that caps the child's address space (RLIMIT_AS).

    The limit is inherited by the child's own children (the PyInstaller bootloader of
    capa starts the real analysis in a child). It only calls ``setrlimit``, which is
    safe between fork and exec.
    """
    limit = max_memory_mb * 1024 * 1024

    def _apply() -> None:
        resource.setrlimit(resource.RLIMIT_AS, (limit, limit))

    return _apply


def run_process_group(
    cmd: list[str],
    *,
    timeout: float,
    env: dict[str, str] | None = None,
    max_memory_mb: int | None = None,
) -> subprocess.CompletedProcess:
    """Runs ``cmd`` in its own session and kills the whole process group when it ends.

    ``subprocess.run`` only kills the direct child on timeout. Several tools leave workers
    behind: the PyGhidra launcher spawns a JVM and decompiler processes, and the PyInstaller
    builds of capa/FLOSS run the real analysis in a child of the bootloader. Orphaned (ppid 1),
    they keep using gigabytes of memory and starve the next tool. The group is also killed
    after a normal exit to reap stragglers. Output is captured as text (UTF-8, replace).
    Raises ``subprocess.TimeoutExpired`` like ``subprocess.run``; never uses a shell.

    ``max_memory_mb`` (> 0) caps the address space of the tool and its children, so a
    runaway tool fails on its own instead of exhausting the machine (the kernel OOM killer
    would also take down unrelated processes such as Ghidra). ``None`` or 0: no limit.
    """
    extra: dict = {}
    if max_memory_mb and max_memory_mb > 0:
        extra["preexec_fn"] = _address_space_limiter(max_memory_mb)
    proc = subprocess.Popen(
        cmd,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        env=env,
        start_new_session=True,
        **extra,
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
