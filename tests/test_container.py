"""Tests for container detection, safe extraction and member selection (no real 7z calls)."""

from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from pathlib import Path

from analyzers import container
from analyzers.container import ContainerListing, Member

NSIS_LISTING = """7-Zip 26.00 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-06-25

Scanning the drive for archives:
1 file, 2048 bytes (2 KiB)

Listing archive: installer.exe

--
Path = installer.exe
Type = Nsis
Physical Size = 2048

----------
Path = $PLUGINSDIR
Size = 0
Attributes = D
Folder = +

Path = $PLUGINSDIR\\System.dll
Size = 4096
Packed Size = 2048
Attributes = A
Folder = -
Encrypted = -

Path = app.exe
Size = 100000
Attributes = A
Folder = -
"""

SFX_7Z_LISTING = """7-Zip 26.00 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-06-25

Listing archive: selfextract.exe

--
Path = selfextract.exe
Type = 7z
Physical Size = 8192

----------
Path = payload.exe
Size = 50000
Attributes = A
Folder = -

Path = docs
Size = 0
Attributes = D
Folder = +
"""

PE_RESOURCES_LISTING = """7-Zip 26.00 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-06-25

Listing archive: sample.exe

--
Path = sample.exe
Type = PE
Physical Size = 4096

----------
Path = .rsrc/MANIFEST/1
Size = 512
Attributes = A
Folder = -

Path = .rsrc/ICON/2
Size = 1024
Attributes = A
Folder = -
"""

ENCRYPTED_LISTING = """7-Zip 26.00 (x64) : Copyright (c) 1999-2025 Igor Pavlov : 2025-06-25

Listing archive: secret.7z

--
Path = secret.7z
Type = 7z
Physical Size = 4096
Encrypted = +

----------
Path = secret.bin
Size = 123456
Attributes = A
Folder = -
Encrypted = +
"""


class FakeSevenZip:
    """Fake ``_run_tool``: answers listings from text and extraction via a writer callback."""

    def __init__(self, listing_stdout: str = "", extractor=None, extract_ok: bool = True):
        self.listing_stdout = listing_stdout
        self.extractor = extractor
        self.extract_ok = extract_ok
        self.calls: list[tuple[list[str], int, str | None]] = []

    def __call__(self, cmd: list[str], timeout: int, cwd: str | None = None):
        self.calls.append((list(cmd), timeout, cwd))
        if len(cmd) > 1 and cmd[1] == "l":
            return subprocess.CompletedProcess(cmd, 0, stdout=self.listing_stdout, stderr="")
        if len(cmd) > 1 and cmd[1] == "x":
            if self.extractor is not None:
                self.extractor(cmd)
            if not self.extract_ok:
                return None
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")
        return None

    @property
    def extract_calls(self) -> list[list[str]]:
        return [cmd for cmd, _timeout, _cwd in self.calls if len(cmd) > 1 and cmd[1] == "x"]


def _listing(archive_type: str, *entries: dict) -> ContainerListing:
    return ContainerListing(archive_type, list(entries))


def _entry(path: str, size: int = 0, folder: bool = False, encrypted: bool = False) -> dict:
    return {"path": path, "size": size, "folder": folder, "encrypted": encrypted}


def _member(name: str, size: int = 0, kind: str = "pe", runtime: bool = False) -> Member:
    return Member(
        name=name,
        path="/nonexistent/" + name,
        size=size,
        kind=kind,
        sha256="",
        entropy=0.0,
        runtime=runtime,
    )


# --- listing / detection -------------------------------------------------------------


def test_list_nsis_parses_type_and_entries(monkeypatch, tmp_path):
    fake = FakeSevenZip(NSIS_LISTING)
    monkeypatch.setattr(container, "_run_tool", fake)

    listing = container.list_container(str(tmp_path / "installer.exe"))

    assert listing.error == ""
    assert listing.archive_type == "nsis"
    assert [entry["path"] for entry in listing.entries] == [
        "$PLUGINSDIR",
        "$PLUGINSDIR\\System.dll",
        "app.exe",
    ]
    assert listing.entries[0]["folder"] is True
    assert listing.entries[0]["size"] == 0
    assert listing.entries[1]["folder"] is False
    assert listing.entries[1]["size"] == 4096
    assert listing.entries[1]["encrypted"] is False
    assert listing.entries[2]["size"] == 100000

    assert fake.calls[0][0] == ["7z", "l", "-slt", "-pcrowbar-no-password", str(tmp_path / "installer.exe")]
    assert fake.calls[0][1] == container.LIST_TIMEOUT
    assert container.is_container(listing) is True


def test_7z_sfx_listing_is_container(monkeypatch, tmp_path):
    fake = FakeSevenZip(SFX_7Z_LISTING)
    monkeypatch.setattr(container, "_run_tool", fake)

    listing = container.list_container(str(tmp_path / "selfextract.exe"))

    assert listing.archive_type == "7z"
    assert [entry["path"] for entry in listing.entries] == ["payload.exe", "docs"]
    assert listing.entries[1]["folder"] is True
    assert container.is_container(listing) is True


def test_pe_resources_listing_is_not_a_container(monkeypatch, tmp_path):
    fake = FakeSevenZip(PE_RESOURCES_LISTING)
    monkeypatch.setattr(container, "_run_tool", fake)

    listing = container.list_container(str(tmp_path / "sample.exe"))

    assert listing.archive_type == "pe"
    assert len(listing.entries) == 2
    assert container.is_container(listing) is False


def test_unknown_or_empty_type_is_not_a_container():
    assert container.is_container(_listing("", _entry("a.exe", 10))) is False
    assert container.is_container(_listing("zip", _entry("dir", 0, folder=True))) is False


def test_encrypted_listing_is_not_a_container(monkeypatch, tmp_path):
    fake = FakeSevenZip(ENCRYPTED_LISTING)
    monkeypatch.setattr(container, "_run_tool", fake)

    listing = container.list_container(str(tmp_path / "secret.7z"))

    assert listing.archive_type == "7z"
    assert listing.entries[0]["encrypted"] is True
    assert container.is_container(listing) is False


def test_list_container_tool_missing_returns_error(monkeypatch, tmp_path):
    monkeypatch.setattr(container, "_run_tool", lambda cmd, timeout, cwd=None: None)

    listing = container.list_container(str(tmp_path / "broken.exe"))

    assert listing.archive_type == ""
    assert listing.entries == []
    assert listing.error
    assert container.is_container(listing) is False


def test_list_container_unparsable_output_returns_error(monkeypatch, tmp_path):
    fake = FakeSevenZip("this is not 7-Zip output\n")
    monkeypatch.setattr(container, "_run_tool", fake)

    listing = container.list_container(str(tmp_path / "broken.exe"))

    assert listing.archive_type == ""
    assert listing.error
    assert "parse" in listing.error


# --- extraction refusals -------------------------------------------------------------


def test_extract_refuses_encrypted_without_extracting(monkeypatch, tmp_path):
    fake = FakeSevenZip(ENCRYPTED_LISTING)
    monkeypatch.setattr(container, "_run_tool", fake)
    listing = container.list_container(str(tmp_path / "secret.7z"))

    members, errors = container.extract_container(str(tmp_path / "secret.7z"), str(tmp_path / "out"), listing)

    assert members == []
    assert any("encrypted" in error for error in errors)
    assert all(error.startswith("container: ") for error in errors)
    assert fake.extract_calls == []


def _list_file_names(cmd: list[str]) -> list[str]:
    list_arg = [arg for arg in cmd if arg.startswith("@")]
    assert len(list_arg) == 1
    with open(list_arg[0][1:], encoding="utf-8") as fh:
        return fh.read().splitlines()


def test_over_size_limit_extracts_only_entries_that_fit(monkeypatch, tmp_path):
    monkeypatch.setattr(container, "MAX_TOTAL_BYTES", 1000)
    seen: dict = {}
    fake = FakeSevenZip(extractor=lambda cmd: seen.setdefault("names", _list_file_names(cmd)))
    monkeypatch.setattr(container, "_run_tool", fake)
    listing = _listing("nsis", _entry("big.bin", 2000), _entry("app.exe", 600), _entry("readme.txt", 10))
    notes: list[str] = []

    _members, errors = container.extract_container(
        str(tmp_path / "big.exe"), str(tmp_path / "out"), listing, notes=notes)

    assert errors == []
    assert seen["names"] == ["readme.txt", "app.exe"]  # big.bin alone exceeds the byte budget
    assert notes and "partial extraction: 2 of 3 entries" in notes[0]


def test_over_count_limit_extracts_a_subset_instead_of_nothing(monkeypatch, tmp_path):
    monkeypatch.setattr(container, "MAX_MEMBERS", 2)
    monkeypatch.setattr(container, "LARGE_DATA_SLOTS", 1)
    seen: dict = {}
    fake = FakeSevenZip(extractor=lambda cmd: seen.setdefault("cmd", cmd))
    monkeypatch.setattr(container, "_run_tool", fake)
    entries = [_entry(f"pad/{i}.txt", 1) for i in range(50)]
    entries += [_entry("payload.dat", 900), _entry("tool.exe", 5), _entry("docs", folder=True)]
    notes: list[str] = []

    _members, errors = container.extract_container(
        str(tmp_path / "many.zip"), str(tmp_path / "out"), _listing("zip", *entries), notes=notes)

    assert errors == []
    cmd = seen["cmd"]
    assert "-spd" in cmd  # wildcard matching disabled for archive-supplied names
    assert cmd[-2] == str(tmp_path / "many.zip") and cmd[-1].startswith("@")
    assert _list_file_names(cmd) == ["payload.dat", "tool.exe"]
    assert "partial extraction: 2 of 52 entries" in notes[0]


def test_under_the_limits_extracts_everything_without_a_list(monkeypatch, tmp_path):
    fake = FakeSevenZip()
    monkeypatch.setattr(container, "_run_tool", fake)
    notes: list[str] = []
    container.extract_container(str(tmp_path / "s.zip"), str(tmp_path / "out"),
                                _listing("zip", _entry("a.exe", 1)), notes=notes)
    assert notes == []
    assert not any(arg.startswith("@") for arg in fake.extract_calls[0])


def test_select_entries_orders_large_data_then_executables_then_scripts():
    entries = [
        _entry("a.txt", 50), _entry("blob.dat", 9000), _entry("run.ps1", 70),
        _entry("app.exe", 10), _entry("lib.dll", 400), _entry("noext", 30), _entry("dir", folder=True),
    ]
    names = [e["path"] for e in container.select_entries(entries, max_files=10, max_bytes=10**9)]
    # Two largest "other" entries first (LARGE_DATA_SLOTS), then executables by size, then scripts.
    assert names == ["blob.dat", "a.txt", "lib.dll", "noext", "app.exe", "run.ps1"]


def test_select_entries_respects_count_and_byte_limits():
    entries = [_entry(f"m{i}.exe", 100) for i in range(10)]
    assert len(container.select_entries(entries, max_files=3, max_bytes=10**9)) == 3
    assert len(container.select_entries(entries, max_files=10, max_bytes=250)) == 2


def test_select_entries_skips_names_with_control_characters():
    entries = [_entry("evil\nother.exe", 10), _entry("ok.exe", 10)]
    assert [e["path"] for e in container.select_entries(entries, 10, 10**9)] == ["ok.exe"]


def test_no_entry_fits_is_an_error_without_extraction(monkeypatch, tmp_path):
    monkeypatch.setattr(container, "MAX_TOTAL_BYTES", 10)
    fake = FakeSevenZip()
    monkeypatch.setattr(container, "_run_tool", fake)
    members, errors = container.extract_container(
        str(tmp_path / "x.zip"), str(tmp_path / "out"), _listing("zip", _entry("huge.exe", 99)), notes=[])
    assert members == [] and fake.extract_calls == []
    assert any("no entry fits" in e for e in errors)


def test_extract_refuses_pe_listing(monkeypatch, tmp_path):
    fake = FakeSevenZip()
    monkeypatch.setattr(container, "_run_tool", fake)
    listing = _listing("pe", _entry(".rsrc/ICON/1", 10))

    members, errors = container.extract_container(str(tmp_path / "sample.exe"), str(tmp_path / "out"), listing)

    assert members == []
    assert any("unsupported container type" in error for error in errors)
    assert fake.extract_calls == []


# --- extraction and classification ---------------------------------------------------


def _write_sample_tree(dest: str, outside_file: Path, outside_dir: Path) -> None:
    root = Path(dest)
    (root / "app.exe").write_bytes(b"MZ" + b"\x90" * 510)
    (root / "app.exe").chmod(0o755)
    (root / "lib.so").write_bytes(b"\x7fELF" + b"\x02\x01\x01" + b"\x00" * 61)
    (root / "blob.bin").write_bytes(os.urandom(100 * 1024))
    (root / "notes.txt").write_bytes(b"plain notes\n")
    (root / "msvcp140.dll").write_bytes(b"MZ" + b"\x00" * 126)
    (root / "empty.dat").write_bytes(b"")
    (root / "sub").mkdir()
    (root / "sub" / "tool.ps1").write_bytes(b"Write-Host hi\n")
    (root / "runner").write_bytes(b"#!/bin/sh\necho hi\n")
    (root / "runner").chmod(0o700)
    os.symlink(outside_file, root / "escape_link")
    os.symlink(outside_dir, root / "escape_dir")


def test_extract_classifies_sanitizes_and_skips_symlinks(monkeypatch, tmp_path):
    dest = tmp_path / "out"
    outside_file = tmp_path / "outside.bin"
    outside_file.write_bytes(b"OUTSIDE")
    outside_dir = tmp_path / "outside_dir"
    outside_dir.mkdir()
    (outside_dir / "secret.txt").write_bytes(b"secret")

    def extractor(cmd: list[str]) -> None:
        _write_sample_tree(dest, outside_file, outside_dir)

    fake = FakeSevenZip(NSIS_LISTING, extractor=extractor)
    monkeypatch.setattr(container, "_run_tool", fake)
    listing = container.list_container(str(tmp_path / "installer.exe"))

    members, errors = container.extract_container(str(tmp_path / "installer.exe"), str(dest), listing)

    names = [member.name for member in members]
    assert names == sorted(names)
    assert "escape_link" not in names
    assert not any(name.startswith("escape_dir/") for name in names)
    assert "secret.txt" not in names
    assert outside_file.read_bytes() == b"OUTSIDE"

    by_name = {member.name: member for member in members}
    assert set(by_name) == {
        "app.exe",
        "lib.so",
        "blob.bin",
        "notes.txt",
        "msvcp140.dll",
        "empty.dat",
        "sub/tool.ps1",
        "runner",
    }
    assert by_name["app.exe"].kind == "pe"
    assert by_name["msvcp140.dll"].kind == "pe"
    assert by_name["lib.so"].kind == "elf"
    assert by_name["blob.bin"].kind == "data"
    assert by_name["notes.txt"].kind == "data"
    assert by_name["empty.dat"].kind == "data"
    assert by_name["sub/tool.ps1"].kind == "script"
    assert by_name["runner"].kind == "script"

    assert by_name["app.exe"].size == 512
    assert by_name["app.exe"].sha256 == hashlib.sha256(b"MZ" + b"\x90" * 510).hexdigest()
    assert by_name["blob.bin"].entropy > 7.5
    assert by_name["empty.dat"].entropy == 0.0
    assert by_name["notes.txt"].entropy < 4.0

    assert by_name["msvcp140.dll"].runtime is True
    assert by_name["app.exe"].runtime is False
    assert by_name["runner"].runtime is False

    for member in members:
        assert stat.S_IMODE(os.lstat(member.path).st_mode) == 0o600

    assert any("symlink" in error and "escape_link" in error for error in errors)
    assert any("escape_dir" in error for error in errors)

    assert fake.extract_calls
    cmd = fake.extract_calls[0]
    assert cmd[:5] == ["7z", "x", "-y", "-bd", "-pcrowbar-no-password"]
    assert f"-o{dest}" in cmd
    assert cmd[-1] == str(tmp_path / "installer.exe")


def test_extract_reports_failure_but_returns_partial_members(monkeypatch, tmp_path):
    dest = tmp_path / "partial"

    def extractor(cmd: list[str]) -> None:
        Path(dest).mkdir(parents=True, exist_ok=True)
        (Path(dest) / "half.exe").write_bytes(b"MZ" + b"\x00" * 10)

    fake = FakeSevenZip(NSIS_LISTING, extractor=extractor, extract_ok=False)
    monkeypatch.setattr(container, "_run_tool", fake)
    listing = container.list_container(str(tmp_path / "installer.exe"))

    members, errors = container.extract_container(str(tmp_path / "installer.exe"), str(dest), listing)

    assert [member.name for member in members] == ["half.exe"]
    assert any("extraction failed" in error for error in errors)


# --- member selection ----------------------------------------------------------------


def test_select_members_orders_runtime_last_exe_first_and_by_size():
    members = [
        _member("a.exe", 10),
        _member("b.dll", 1000),
        _member("vcruntime140.dll", 5000, runtime=True),
        _member("big.dll", 900),
        _member("tool.exe", 50),
        _member("data.bin", 10**9, kind="data"),
        _member("lib.so", 800, kind="elf"),
        _member("msvcp140.dll", 7000, runtime=True),
        _member("noext", 60, kind="elf"),
    ]

    selected = container.select_members(members, 100)

    assert [member.name for member in selected] == [
        "noext",
        "tool.exe",
        "a.exe",
        "b.dll",
        "big.dll",
        "lib.so",
        "msvcp140.dll",
        "vcruntime140.dll",
    ]
    assert container.select_members(members, 3) == selected[:3]
    assert container.select_members(members, 0) == []


def test_select_members_only_pe_and_elf():
    members = [
        _member("script.ps1", 999, kind="script"),
        _member("blob.bin", 999, kind="data"),
        _member("real.exe", 1),
    ]

    assert [member.name for member in container.select_members(members, 10)] == ["real.exe"]


def test_encrypted_blobs_needs_data_size_and_entropy():
    random_blob = Member("blob.bin", "/x/blob.bin", 100 * 1024, "data", "", 7.9, False)
    low_entropy = Member("zeros.bin", "/x/zeros.bin", 100 * 1024, "data", "", 1.0, False)
    too_small = Member("tiny.bin", "/x/tiny.bin", 1024, "data", "", 7.9, False)
    pe_blob = Member("packed.exe", "/x/packed.exe", 100 * 1024, "pe", "", 7.9, False)

    assert container.encrypted_blobs([random_blob, low_entropy, too_small, pe_blob]) == [random_blob]


# --- entropy -------------------------------------------------------------------------


def test_shannon_entropy_zero_bytes_and_random(tmp_path):
    zeros = tmp_path / "zeros.bin"
    zeros.write_bytes(b"\x00" * 4096)
    random_file = tmp_path / "random.bin"
    random_file.write_bytes(os.urandom(100 * 1024))

    assert container.shannon_entropy(str(zeros)) == 0.0
    assert container.shannon_entropy(str(random_file)) > 7.5
    assert container.shannon_entropy(str(tmp_path / "missing.bin")) == 0.0


# Real 7-Zip 26 layout for an NSIS installer: one header block per nesting level, outermost
# (the PE stub) first. Only the innermost Type says what 7-Zip lists and extracts.
NESTED_NSIS_LISTING = """7-Zip 26.01 (x64) : Copyright (c) 1999-2026 Igor Pavlov : 2026-04-27

Listing archive: setup.exe

--
Path = setup.exe
Type = PE
Physical Size = 7048536
File Alignment = 512
{
FileVersion: 1.0.0.0
ProductName: Example App
Data Directories: 16
{
index=1 name=IMPORT VA=0x84FC Size=160
}
}
----
Path = [0]
Size = 6845800
Packed Size = 6845800
--
Path = [0]
Type = Nsis
Physical Size = 6845794
Method = LZMA:23
Solid = +
SubType = NSIS-3 Unicode

----------
Path = app.exe
Size = 120000
Packed Size = 
Modified = 2026-11-11 20:08:34
Attributes = A

Path = $PLUGINSDIR\\nsExec.dll
Size = 7168
Packed Size = 
Attributes = A

"""


def test_nested_nsis_listing_uses_innermost_type(monkeypatch, tmp_path):
    monkeypatch.setattr(container, "_run_tool", FakeSevenZip(NESTED_NSIS_LISTING))

    listing = container.list_container(str(tmp_path / "setup.exe"))

    assert listing.archive_type == "nsis"
    assert [entry["path"] for entry in listing.entries] == ["app.exe", "$PLUGINSDIR\\nsExec.dll"]
    assert container.is_container(listing) is True
