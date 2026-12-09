"""Small helpers shared by the analyzer modules."""

from __future__ import annotations

import os
import resource
import signal
import subprocess
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from contextvars import ContextVar
from typing import Any


def _unique(items: list[str]) -> list[str]:
    """Deduplicates while preserving order."""
    return list(dict.fromkeys(items))


# --------------------------------------------------------------------------- #
# Tool metrics: wall time and sampled peak memory per tool call (measurement only)
# --------------------------------------------------------------------------- #
RSS_SAMPLE_INTERVAL_S = 0.5
_CURRENT_METRIC: ContextVar[dict[str, Any] | None] = ContextVar("crowbar_tool_metric", default=None)


@contextmanager
def measure(tool: str, target: str, sink: list[dict[str, Any]]) -> Iterator[dict[str, Any]]:
    """Times a tool call and appends one record to ``sink``.

    Record: ``tool``, ``target`` (``"main"`` or a container member name), ``secs`` (wall
    time), ``peak_rss_mb`` (highest sampled RSS of the tool's process group across the
    subprocesses started inside the block; ``None`` for in-process tools or when /proc is
    unavailable), ``subprocesses`` and ``status`` (``ok``; the caller may set ``error`` or
    ``timeout``; ``exception`` if the block raised). Sampling every
    ``RSS_SAMPLE_INTERVAL_S`` can miss very short spikes.
    """
    record: dict[str, Any] = {
        "tool": tool, "target": target, "secs": None, "peak_rss_mb": None,
        "subprocesses": 0, "status": "ok",
    }
    token = _CURRENT_METRIC.set(record)
    start = time.monotonic()
    try:
        yield record
    except BaseException:
        record["status"] = "exception"
        raise
    finally:
        record["secs"] = round(time.monotonic() - start, 2)
        _CURRENT_METRIC.reset(token)
        sink.append(record)


def status_from_errors(messages: list[str]) -> str:
    """``ok`` without messages, ``timeout`` if any mentions a timeout, otherwise ``error``."""
    if not messages:
        return "ok"
    return "timeout" if any("timeout" in str(m).lower() for m in messages) else "error"


def _group_rss_bytes(pgid: int) -> int | None:
    """Sum of the resident set sizes of all processes in group ``pgid`` (Linux /proc)."""
    try:
        entries = os.listdir("/proc")
    except OSError:
        return None
    page = os.sysconf("SC_PAGE_SIZE")
    total = 0
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            with open(f"/proc/{entry}/stat", "rb") as fh:
                data = fh.read()
            # Fields after "(comm)": state, ppid, pgrp, ... rss is field 24 (index 21 here).
            fields = data[data.rfind(b")") + 2:].split()
            if int(fields[2]) == pgid:
                total += int(fields[21]) * page
        except (OSError, ValueError, IndexError):
            continue
    return total


class _RssSampler:
    """Background thread that tracks the peak RSS of one process group."""

    def __init__(self, pgid: int, interval: float = RSS_SAMPLE_INTERVAL_S) -> None:
        self.pgid = pgid
        self.interval = interval
        self.peak: int | None = None
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _sample(self) -> None:
        value = _group_rss_bytes(self.pgid)
        if value is not None and (self.peak is None or value > self.peak):
            self.peak = value

    def _run(self) -> None:
        while True:
            self._sample()
            if self._stop.wait(self.interval):
                return

    def start(self) -> None:
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        self._thread.join(timeout=5)


def _record_subprocess(sampler: _RssSampler | None) -> None:
    record = _CURRENT_METRIC.get()
    if record is None:
        return
    record["subprocesses"] += 1
    if sampler is not None and sampler.peak is not None:
        peak_mb = round(sampler.peak / (1024 * 1024), 1)
        if record["peak_rss_mb"] is None or peak_mb > record["peak_rss_mb"]:
            record["peak_rss_mb"] = peak_mb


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
    # Only sample memory while a ``measure`` block is open (the group id is the pid).
    sampler = _RssSampler(proc.pid) if _CURRENT_METRIC.get() is not None else None
    if sampler is not None:
        sampler.start()
    try:
        stdout, stderr = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        _kill_group(proc.pid)
        proc.communicate()
        raise
    finally:
        if sampler is not None:
            sampler.stop()
        _record_subprocess(sampler)
        _kill_group(proc.pid)
    return subprocess.CompletedProcess(cmd, proc.returncode, stdout=stdout, stderr=stderr)
