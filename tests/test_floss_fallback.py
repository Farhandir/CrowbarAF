"""FLOSS failure -> built-in static strings fallback (synthetic bytes; FLOSS is faked)."""
from __future__ import annotations

import subprocess

import analyzers.capa_floss as cf


def _blob(tmp_path, data: bytes, name: str = "a.elf") -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


def _failing_floss(*_args, **_kwargs):
    return subprocess.CompletedProcess(args=["floss"], returncode=1, stdout="", stderr="unsupported format")


def test_extract_static_strings_ascii_and_utf16(tmp_path):
    data = (b"\x7fELF\x00\x01\x02" + b"http://203.0.113.7/gate.php" + b"\x00\xff"
            + "C:\\Users\\Public\\run.exe".encode("utf-16-le") + b"\x00\x00ab\x00cd")
    strings = cf.extract_static_strings(_blob(tmp_path, data))
    assert "http://203.0.113.7/gate.php" in strings
    assert "C:\\Users\\Public\\run.exe" in strings
    assert "ab" not in strings and "cd" not in strings  # below the minimum length


def test_extract_static_strings_finds_runs_across_chunk_borders(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "_STATIC_STRINGS_CHUNK", 64)
    monkeypatch.setattr(cf, "_STATIC_STRINGS_OVERLAP", 48)
    url = b"http://198.51.100.4/x.bin"
    data = b"\x00" * 50 + url + b"\x00" * 100
    assert url.decode() in cf.extract_static_strings(_blob(tmp_path, data))


def test_extract_static_strings_respects_max_bytes(tmp_path):
    data = b"\x00" * 128 + b"http://203.0.113.9/late"
    assert cf.extract_static_strings(_blob(tmp_path, data), max_bytes=128) == []


def test_extract_static_strings_missing_file_is_empty(tmp_path):
    assert cf.extract_static_strings(str(tmp_path / "missing")) == []


def test_floss_failure_falls_back_to_static_iocs(tmp_path, monkeypatch):
    monkeypatch.setattr(cf, "run_process_group", _failing_floss)
    data = b"\x7fELF" + b"\x00" * 16 + b"http://203.0.113.7/gate.php\x00just some text\x00"
    iocs, hints = cf.run_floss_with_hints(_blob(tmp_path, data))
    assert iocs == ["http://203.0.113.7/gate.php"]  # IoC filter drops plain text
    assert hints == []


def test_floss_timeout_falls_back_to_static_iocs(tmp_path, monkeypatch):
    def timeout(*_a, **_k):
        raise subprocess.TimeoutExpired(cmd="floss", timeout=1)

    monkeypatch.setattr(cf, "run_process_group", timeout)
    data = b"\x00" * 8 + b"HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run\x00"
    iocs, _ = cf.run_floss_with_hints(_blob(tmp_path, data, "big.exe"))
    assert iocs == ["HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run"]


def test_floss_success_does_not_use_fallback(tmp_path, monkeypatch):
    def ok(*_a, **_k):
        return subprocess.CompletedProcess(args=["floss"], returncode=0, stdout='{"strings": {}}', stderr="")

    monkeypatch.setattr(cf, "run_process_group", ok)
    monkeypatch.setattr(cf, "extract_static_strings", lambda *_a, **_k: (_ for _ in ()).throw(AssertionError))
    data = b"http://203.0.113.7/should-not-appear"
    assert cf.run_floss_with_hints(_blob(tmp_path, data)) == ([], [])
