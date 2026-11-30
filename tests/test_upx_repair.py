"""Tests for repairing tampered UPX-packed ELF files (synthetic layouts + optional real upx)."""

from __future__ import annotations

import os
import shutil
import struct
import subprocess
from pathlib import Path

import pytest

from analyzers import unpack


def _build_elf(
    bits: int = 64,
    endian: str = "<",
    *,
    magic: bytes = b"UPX!",
    pack_magic: bytes | None = None,
    extra_magics: int = 0,
    with_pack: bool = True,
    u_file_size: int = 0x1234,
    p_filesize: int = 0x1000,
    p_blocksize: int = 0x800,
    append: bytes = b"",
    pack_off: int = 0x800,
) -> tuple[bytes, int, int]:
    """Builds a fake UPX ELF layout; returns ``(data, l_info_off, p_info_off)``."""
    assert bits in (32, 64)
    ei_data = 1 if endian == "<" else 2
    ident = b"\x7fELF" + bytes([bits // 32, ei_data, 1]) + b"\x00" * 9

    if bits == 64:
        phoff, phentsize, phnum = 0x40, 56, 2
    else:
        phoff, phentsize, phnum = 0x34, 32, 2
    l_info_off = phoff + phnum * phentsize
    p_info_off = l_info_off + 12

    buf = bytearray(b"\x00" * phoff)
    buf[:16] = ident
    if bits == 64:
        struct.pack_into(endian + "Q", buf, 0x20, phoff)
        struct.pack_into(endian + "H", buf, 0x36, phentsize)
        struct.pack_into(endian + "H", buf, 0x38, phnum)
    else:
        struct.pack_into(endian + "I", buf, 0x1C, phoff)
        struct.pack_into(endian + "H", buf, 0x2A, phentsize)
        struct.pack_into(endian + "H", buf, 0x2C, phnum)

    buf += b"\x00" * (phnum * phentsize)
    assert len(buf) == l_info_off
    buf += struct.pack(endian + "I", 0xDEADBEEF)  # l_info checksum
    buf += magic  # l_info magic
    buf += struct.pack(endian + "HBB", 0, 0, 0)  # lsize, version, format
    assert len(buf) == p_info_off
    buf += struct.pack(endian + "III", 1, p_filesize, p_blocksize)  # progid, filesize, blocksize

    if with_pack:
        filler_len = pack_off - len(buf)
        assert filler_len >= 4 + 8 * extra_magics
        filler = bytearray(filler_len)
        for i in range(extra_magics):
            pos = 8 + 8 * i
            filler[pos:pos + 4] = magic
        buf += filler

        pack_header = bytearray(b"\x00" * 32)
        pack_header[:4] = pack_magic if pack_magic is not None else magic
        struct.pack_into(endian + "I", pack_header, 24, u_file_size)
        struct.pack_into(endian + "I", pack_header, 28, p_info_off)
        buf += pack_header

    buf += append
    return bytes(buf), l_info_off, p_info_off


def _write(tmp_path, name: str, data: bytes) -> str:
    path = tmp_path / name
    path.write_bytes(data)
    return str(path)


class TestTrailingData:
    def test_removes_appended_bytes(self, tmp_path) -> None:
        data, _, _ = _build_elf(append=b"x" * 900)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        fixes = unpack.repair_upx_elf(src, str(dst))

        assert fixes == ["removed 900 trailing bytes"]
        assert dst.read_bytes() == data[:-900]
        assert (tmp_path / "packed").read_bytes() == data  # original untouched

    @pytest.mark.parametrize("bits,endian", [(32, ">"), (64, "<")])
    def test_removes_trailing_data_both_layouts(self, tmp_path, bits: int, endian: str) -> None:
        data, _, _ = _build_elf(bits, endian, append=b'{"config":1}' * 75)
        src = _write(tmp_path, "packed", data)

        fixes = unpack.repair_upx_elf(src, str(tmp_path / "repaired"))

        assert fixes == ["removed 900 trailing bytes"]
        assert (tmp_path / "repaired").read_bytes() == data[:-900]


class TestMagicRestore:
    @pytest.mark.parametrize("extra", range(0, 7))  # 2..8 occurrences in total
    def test_restores_custom_magic(self, tmp_path, extra: int) -> None:
        custom = b"XYZZ"
        data, l_info_off, _ = _build_elf(magic=custom, extra_magics=extra)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        fixes = unpack.repair_upx_elf(src, str(dst))

        expected_count = 2 + extra
        assert fixes == [f"restored UPX! magic ({expected_count} occurrences)"]
        repaired = dst.read_bytes()
        assert repaired[l_info_off + 4:l_info_off + 8] == b"UPX!"
        assert custom not in repaired
        assert repaired.count(b"UPX!") == expected_count

    @pytest.mark.parametrize("bits,endian", [(32, ">"), (64, "<")])
    def test_restores_custom_magic_in_both_layouts(self, tmp_path, bits: int, endian: str) -> None:
        custom = b"\x01\x02\x03\x04"
        data, l_info_off, _ = _build_elf(bits, endian, magic=custom)
        src = _write(tmp_path, "packed", data)

        fixes = unpack.repair_upx_elf(src, str(tmp_path / "repaired"))

        assert fixes and "restored UPX! magic (2 occurrences)" in fixes
        assert (tmp_path / "repaired").read_bytes()[l_info_off + 4:l_info_off + 8] == b"UPX!"

    def test_single_occurrence_rejected(self, tmp_path) -> None:
        custom = b"QWER"
        data, _, _ = _build_elf(magic=custom, pack_magic=b"UPX!")
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        assert unpack.repair_upx_elf(src, str(dst)) == []
        assert not dst.exists()

    def test_too_many_occurrences_rejected(self, tmp_path) -> None:
        custom = b"QWER"
        data, _, _ = _build_elf(magic=custom, extra_magics=7)  # 9 occurrences
        src = _write(tmp_path, "packed", data)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()

    def test_all_zero_magic_rejected(self, tmp_path) -> None:
        data, _, _ = _build_elf(magic=b"\x00\x00\x00\x00")
        src = _write(tmp_path, "packed", data)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()


class TestSizes:
    def test_both_zeroed_fields_restored(self, tmp_path) -> None:
        data, _, p_info_off = _build_elf(p_filesize=0, p_blocksize=0, u_file_size=0x2222)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        fixes = unpack.repair_upx_elf(src, str(dst))

        assert fixes == ["restored p_filesize/p_blocksize"]
        repaired = dst.read_bytes()
        assert struct.unpack_from("<II", repaired, p_info_off + 4) == (0x2222, 0x2222)

    def test_single_zeroed_field_restored(self, tmp_path) -> None:
        data, _, p_info_off = _build_elf(p_filesize=0, p_blocksize=0x800, u_file_size=0x3333)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        fixes = unpack.repair_upx_elf(src, str(dst))

        assert fixes == ["restored p_filesize/p_blocksize"]
        repaired = dst.read_bytes()
        assert struct.unpack_from("<II", repaired, p_info_off + 4) == (0x3333, 0x800)

    def test_nonzero_sizes_unchanged_and_no_write(self, tmp_path) -> None:
        data, _, _ = _build_elf(p_filesize=0x1000, p_blocksize=0x800)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        assert unpack.repair_upx_elf(src, str(dst)) == []
        assert not dst.exists()

    def test_zero_u_file_size_does_not_restore(self, tmp_path) -> None:
        data, _, _ = _build_elf(p_filesize=0, p_blocksize=0, u_file_size=0)
        src = _write(tmp_path, "packed", data)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()


class TestNoRepair:
    def test_no_pack_header_returns_empty(self, tmp_path) -> None:
        data, _, _ = _build_elf(with_pack=False, append=b"trailing")
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        assert unpack.repair_upx_elf(src, str(dst)) == []
        assert not dst.exists()

    def test_already_correct_file_is_not_written(self, tmp_path) -> None:
        data, _, _ = _build_elf()
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        assert unpack.repair_upx_elf(src, str(dst)) == []
        assert not dst.exists()
        assert (tmp_path / "packed").read_bytes() == data

    def test_non_elf_returns_empty(self, tmp_path) -> None:
        src = _write(tmp_path, "blob", b"MZ\x90\x00" + b"\x00" * 512)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()

    def test_truncated_elf_returns_empty(self, tmp_path) -> None:
        src = _write(tmp_path, "short", b"\x7fELF\x02\x01\x01" + b"\x00" * 8)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()

    def test_invalid_class_or_data_byte_returns_empty(self, tmp_path) -> None:
        data, _, _ = _build_elf()
        bad_class = bytearray(data)
        bad_class[4] = 0
        bad_data = bytearray(data)
        bad_data[5] = 0
        for name, blob in (("class", bad_class), ("data", bad_data)):
            src = _write(tmp_path, name, bytes(blob))
            assert unpack.repair_upx_elf(src, str(tmp_path / f"out_{name}")) == []

    def test_oversized_input_returns_empty(self, tmp_path, monkeypatch) -> None:
        monkeypatch.setattr(unpack, "UPX_REPAIR_MAX_BYTES", 1024)
        src = _write(tmp_path, "big", b"\x7fELF" + b"\x00" * 1030)

        assert unpack.repair_upx_elf(src, str(tmp_path / "repaired")) == []
        assert not (tmp_path / "repaired").exists()

    def test_missing_input_returns_empty(self, tmp_path) -> None:
        assert unpack.repair_upx_elf(str(tmp_path / "missing"), str(tmp_path / "repaired")) == []


class TestOutput:
    def test_dst_mode_is_0600(self, tmp_path) -> None:
        data, _, _ = _build_elf(append=b"z" * 32)
        src = _write(tmp_path, "packed", data)
        dst = tmp_path / "repaired"

        assert unpack.repair_upx_elf(src, str(dst))

        assert os.stat(dst).st_mode & 0o777 == 0o600


# --------------------------------------------------------------------------- #
# Real upx integration (skipped when upx is unavailable or packing fails)
# --------------------------------------------------------------------------- #
def _pack_system_elf(tmp_path) -> tuple[str, str] | None:
    upx = shutil.which("upx")
    if upx is None:
        return None
    for candidate in ("/usr/bin/true", "/bin/true", "/usr/bin/ls"):
        if not os.path.isfile(candidate):
            continue
        packed = str(tmp_path / "packed")
        try:
            proc = subprocess.run(
                [upx, "-q", "-o", packed, candidate],
                capture_output=True,
                text=True,
                timeout=60,
                check=False,
            )
        except (OSError, subprocess.SubprocessError):
            continue
        if proc.returncode == 0 and os.path.isfile(packed):
            return candidate, packed
    return None


def _elf_p_info_off(data: bytes) -> int:
    ei_class, ei_data = data[4], data[5]
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 1:
        phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
        phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
        phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]
    else:
        phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
        phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
        phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
    return phoff + phnum * phentsize + 12


@pytest.mark.skipif(shutil.which("upx") is None, reason="upx is not installed")
def test_real_upx_trailing_data_and_zeroed_sizes(tmp_path) -> None:
    packed_info = _pack_system_elf(tmp_path)
    if packed_info is None:
        pytest.skip("could not pack a system ELF with upx")
    _, packed = packed_info
    packed_bytes = Path(packed).read_bytes()

    # Variant 1: 900 bytes appended after the UPX trailer.
    tampered = tmp_path / "tampered_appended"
    tampered.write_bytes(packed_bytes + (b'{"config":1}' * 75))
    unpacked = tmp_path / "unpacked_appended"
    assert unpack._run_upx_unpack(str(tampered), str(unpacked)) is False

    repaired = tmp_path / "repaired_appended"
    fixes = unpack.repair_upx_elf(str(tampered), str(repaired))
    assert any("removed 900 trailing bytes" in fix for fix in fixes)
    assert unpack._run_upx_unpack(str(repaired), str(unpacked)) is True
    assert unpacked.read_bytes()[:4] == b"\x7fELF"

    # Variant 2: p_filesize zeroed.
    zeroed = bytearray(packed_bytes)
    p_info_off = _elf_p_info_off(zeroed)
    endian = "<" if zeroed[5] == 1 else ">"
    struct.pack_into(endian + "I", zeroed, p_info_off + 4, 0)
    zeroed_path = tmp_path / "tampered_zeroed"
    zeroed_path.write_bytes(zeroed)
    unpacked_zeroed = tmp_path / "unpacked_zeroed"
    assert unpack._run_upx_unpack(str(zeroed_path), str(unpacked_zeroed)) is False

    repaired_zeroed = tmp_path / "repaired_zeroed"
    fixes = unpack.repair_upx_elf(str(zeroed_path), str(repaired_zeroed))
    assert "restored p_filesize/p_blocksize" in fixes
    assert unpack._run_upx_unpack(str(repaired_zeroed), str(unpacked_zeroed)) is True
    assert unpacked_zeroed.read_bytes()[:4] == b"\x7fELF"
