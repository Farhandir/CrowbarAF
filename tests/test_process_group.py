"""analyzers.common.run_process_group: the whole process group dies, not only the child."""

from __future__ import annotations

import os
import subprocess
import sys
import time

import pytest

from analyzers import common


class FakePopen:
    pid = 4242
    returncode = 0
    timeouts = 0

    def __init__(self, cmd, **kwargs):
        assert kwargs["start_new_session"] is True
        assert "shell" not in kwargs
        self.calls = 0

    def communicate(self, timeout=None):
        self.calls += 1
        if self.calls <= self.timeouts:
            raise subprocess.TimeoutExpired("tool", timeout)
        return "out", "err"


def test_timeout_kills_group_and_reraises(monkeypatch) -> None:
    killed: list[int] = []
    monkeypatch.setattr(common.os, "killpg", lambda pgid, sig: killed.append(pgid))
    monkeypatch.setattr(common.subprocess, "Popen", type("P", (FakePopen,), {"timeouts": 1}))

    with pytest.raises(subprocess.TimeoutExpired):
        common.run_process_group(["tool"], timeout=1)
    assert killed and set(killed) == {4242}


def test_normal_exit_returns_output_and_reaps_group(monkeypatch) -> None:
    killed: list[int] = []
    monkeypatch.setattr(common.os, "killpg", lambda pgid, sig: killed.append(pgid))
    monkeypatch.setattr(common.subprocess, "Popen", FakePopen)

    res = common.run_process_group(["tool"], timeout=1)
    assert (res.returncode, res.stdout, res.stderr) == (0, "out", "err")
    assert killed == [4242]


def _alive(pid: int) -> bool:
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # A killed child of a dead parent may linger as a zombie until init reaps it.
    try:
        with open(f"/proc/{pid}/stat", encoding="utf-8") as fh:
            return fh.read().split(")")[-1].split()[0] != "Z"
    except OSError:
        return False


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs /proc and process groups")
def test_real_grandchild_is_killed_on_timeout(tmp_path) -> None:
    """Mimics a PyInstaller tool: the launcher's worker child must not outlive the timeout."""
    pid_file = tmp_path / "worker.pid"
    launcher = (
        "import subprocess, sys, time\n"
        "w = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
        f"open({str(pid_file)!r}, 'w').write(str(w.pid))\n"
        "time.sleep(60)\n"
    )
    with pytest.raises(subprocess.TimeoutExpired):
        common.run_process_group([sys.executable, "-c", launcher], timeout=2)

    worker = int(pid_file.read_text())
    deadline = time.monotonic() + 5
    while _alive(worker) and time.monotonic() < deadline:
        time.sleep(0.05)
    assert not _alive(worker)


def test_no_memory_limit_by_default(monkeypatch) -> None:
    seen: dict = {}

    class P(FakePopen):
        def __init__(self, cmd, **kwargs):
            seen.update(kwargs)
            super().__init__(cmd, **kwargs)

    monkeypatch.setattr(common.os, "killpg", lambda pgid, sig: None)
    monkeypatch.setattr(common.subprocess, "Popen", P)
    common.run_process_group(["tool"], timeout=1)
    common.run_process_group(["tool"], timeout=1, max_memory_mb=0)
    assert "preexec_fn" not in seen


_ALLOC = "import sys; b = bytearray(int(sys.argv[1]) * 1024 * 1024); print(len(b))"


def test_memory_limit_makes_a_runaway_child_fail() -> None:
    # 512 MB address space is far too small for a 1 GB allocation: the child fails alone.
    res = common.run_process_group(
        [sys.executable, "-c", _ALLOC, "1024"], timeout=30, max_memory_mb=512
    )
    assert res.returncode != 0
    assert "MemoryError" in res.stderr


def test_memory_limit_lets_a_normal_child_finish() -> None:
    res = common.run_process_group(
        [sys.executable, "-c", _ALLOC, "16"], timeout=30, max_memory_mb=2048
    )
    assert res.returncode == 0
    assert res.stdout.strip() == str(16 * 1024 * 1024)
