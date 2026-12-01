"""Static Shell Link (.lnk) parsing: structures, hostile input and suspicion heuristics.

Every buffer is synthetic and built with ``struct.pack`` inside this file; the only
"targets" are harmless example paths (example.com, 192.0.2.x style data).
"""

from __future__ import annotations

import random
import struct
import time
import uuid

import pytest

from analyzers.lnk import (
    LNK_CLSID,
    MAX_LNK_STRING_CHARS,
    LnkInfo,
    effective_target,
    lnk_command_line,
    lnk_suspicious_reasons,
    parse_lnk,
)

# LinkFlags (MS-SHLLINK 2.1)
HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080

ENVIRONMENT_VARIABLE_DATA_BLOCK = 0xA0000001
ICON_ENVIRONMENT_DATA_BLOCK = 0xA0000007


# --------------------------------------------------------------------------- #
# Synthetic LNK builders
# --------------------------------------------------------------------------- #
def _string_field(value: str, unicode: bool) -> bytes:
    """Builds a StringData field (u16 char count + chars, not NUL-terminated)."""
    if unicode:
        return struct.pack("<H", len(value)) + value.encode("utf-16-le")
    raw = value.encode("cp1252")
    return struct.pack("<H", len(raw)) + raw


def _link_info(
    *,
    local: str = "",
    suffix: str = "",
    unicode_local: str = "",
    unicode_suffix: str = "",
    header_size: int = 0x1C,
) -> bytes:
    """Builds a LinkInfo structure (ANSI 0x1C header or Unicode 0x24 header)."""
    body = b""
    local_offset = 0
    suffix_offset = 0
    unicode_local_offset = 0
    unicode_suffix_offset = 0
    if local:
        local_offset = header_size + len(body)
        body += local.encode("cp1252") + b"\x00"
    if suffix:
        suffix_offset = header_size + len(body)
        body += suffix.encode("cp1252") + b"\x00"
    if header_size >= 0x24:
        if unicode_local:
            unicode_local_offset = header_size + len(body)
            body += unicode_local.encode("utf-16-le") + b"\x00\x00"
        if unicode_suffix:
            unicode_suffix_offset = header_size + len(body)
            body += unicode_suffix.encode("utf-16-le") + b"\x00\x00"
    size = header_size + len(body)
    fields = [size, header_size, 1, 0, local_offset, 0, suffix_offset]
    if header_size >= 0x24:
        fields += [unicode_local_offset, unicode_suffix_offset]
    return struct.pack(f"<{len(fields)}I", *fields) + body


def _extra_block(signature: int, ansi: str = "", unicode_text: str = "") -> bytes:
    """Builds a fixed-size environment data block (TargetAnsi 260 + TargetUnicode 520)."""
    ansi_field = ansi.encode("cp1252")[:259].ljust(260, b"\x00")
    unicode_field = unicode_text.encode("utf-16-le")[:518].ljust(520, b"\x00")
    payload = ansi_field + unicode_field
    return struct.pack("<II", 8 + len(payload), signature) + payload


# --------------------------------------------------------------------------- #
# Synthetic shell items (LinkTargetIDList)
# --------------------------------------------------------------------------- #
MY_COMPUTER_GUID = "{20d04fe0-3aea-1069-a2d8-08002b30309d}"
OTHER_ROOT_GUID = "{00021401-0000-0000-c000-000000000046}"
EXTENSION_BLOCK_SIGNATURE = 0xBEEF0004


def _shell_item(data: bytes) -> bytes:
    """Wraps shell item data in its u16 ItemIDSize (size includes the size field)."""
    return struct.pack("<H", 2 + len(data)) + data


def _guid_bytes_le(guid: str) -> bytes:
    """Encodes a canonical GUID string in the shell item little-endian layout."""
    return uuid.UUID(guid.strip("{}")).bytes_le


def build_root_item(guid: str) -> bytes:
    """Builds a 0x1F root folder shell item (sort index + CLSID)."""
    return _shell_item(b"\x1f\x50" + _guid_bytes_le(guid))


def build_volume_item(drive: str = "C:\\") -> bytes:
    """Builds a 0x2F volume shell item carrying an ASCII drive string."""
    return _shell_item(b"\x2f" + drive.encode("cp1252") + b"\x00")


def build_volume_guid_item(guid: str) -> bytes:
    """Builds a 0x2E volume shell item carrying a GUID instead of a drive string."""
    return _shell_item(b"\x2e" + _guid_bytes_le(guid))


def build_extension_block(long_name: str, version: int = 9) -> bytes:
    """Builds a BEEF0004 extension block placing the long name at the versioned offset."""
    if version >= 9:
        name_offset = 46
    elif version == 8:
        name_offset = 42
    elif version == 7:
        name_offset = 38
    else:
        name_offset = 20
    body = struct.pack("<I", EXTENSION_BLOCK_SIGNATURE).ljust(name_offset - 4, b"\x00")
    body += long_name.encode("utf-16-le") + b"\x00\x00"
    return struct.pack("<HH", 4 + len(body), version) + body


def build_file_item(
    name: str,
    long_name: str | None = None,
    ext_version: int = 9,
    is_dir: bool = False,
    unicode_primary: bool = False,
) -> bytes:
    """Builds a 0x31/0x32 file entry shell item with an optional extension block."""
    type_byte = 0x31 if is_dir else 0x32
    if unicode_primary:
        type_byte |= 0x04
    attributes = 0x10 if is_dir else 0x20
    header = struct.pack("<BBIIH", type_byte, 0, 0, 0, attributes)
    if unicode_primary:
        primary = name.encode("utf-16-le") + b"\x00\x00"
    else:
        primary = name.encode("cp1252") + b"\x00"
        if len(primary) % 2:
            primary += b"\x00"
    data = header + primary
    if long_name is not None:
        data += build_extension_block(long_name, ext_version)
    return _shell_item(data)


def build_network_item(location: str) -> bytes:
    """Builds a 0x43 network location shell item (flags + ASCII UNC path)."""
    return _shell_item(b"\x43\x01" + location.encode("cp1252") + b"\x00")


def build_idlist(items: list[bytes]) -> bytes:
    """Concatenates shell items and appends the u16 IDList terminator."""
    return b"".join(items) + b"\x00\x00"


def _header(
    flags: int,
    *,
    show_command: int = 1,
    clsid: bytes = LNK_CLSID,
    header_size: int = 0x4C,
) -> bytes:
    """Builds the fixed 0x4C-byte Shell Link header."""
    return (
        struct.pack("<I", header_size)
        + clsid
        + struct.pack("<I", flags)
        + struct.pack("<I", 0x20)  # FileAttributes
        + b"\x00" * 24  # creation/access/write times
        + struct.pack("<I", 0)  # FileSize
        + struct.pack("<i", 0)  # IconIndex
        + struct.pack("<I", show_command)
        + struct.pack("<H", 0)  # HotKey
        + b"\x00" * 10  # reserved
    )


def build_lnk(
    *,
    target: str = "",
    target_suffix: str = "",
    args: str = "",
    icon: str = "",
    unicode: bool = True,
    env_target: str | None = None,
    idlist: bytes = b"",
    workdir: str = "",
    name: str = "",
    relative_path: str = "",
    link_info: bytes | None = None,
    icon_block_target: str = "",
) -> bytes:
    """Assembles header + optional IDList + LinkInfo + StringData + ExtraData + terminal."""
    flags = 0
    prefix = b""
    if idlist:
        flags |= HAS_LINK_TARGET_ID_LIST
        prefix += struct.pack("<H", len(idlist)) + idlist
    if target or link_info is not None:
        flags |= HAS_LINK_INFO
        if link_info is not None:
            prefix += link_info
        elif unicode:
            prefix += _link_info(
                unicode_local=target,
                unicode_suffix=target_suffix,
                header_size=0x24,
            )
        else:
            prefix += _link_info(local=target, suffix=target_suffix, header_size=0x1C)
    if name:
        flags |= HAS_NAME
    if relative_path:
        flags |= HAS_RELATIVE_PATH
    if workdir:
        flags |= HAS_WORKING_DIR
    if args:
        flags |= HAS_ARGUMENTS
    if icon:
        flags |= HAS_ICON_LOCATION
    if unicode:
        flags |= IS_UNICODE

    strings = b""
    if name:
        strings += _string_field(name, unicode)
    if relative_path:
        strings += _string_field(relative_path, unicode)
    if workdir:
        strings += _string_field(workdir, unicode)
    if args:
        strings += _string_field(args, unicode)
    if icon:
        strings += _string_field(icon, unicode)

    extra = b""
    if env_target:
        extra += _extra_block(
            ENVIRONMENT_VARIABLE_DATA_BLOCK,
            ansi=env_target,
            unicode_text=env_target if unicode else "",
        )
    if icon_block_target:
        extra += _extra_block(
            ICON_ENVIRONMENT_DATA_BLOCK,
            ansi=icon_block_target,
            unicode_text=icon_block_target if unicode else "",
        )

    return _header(flags) + prefix + strings + extra + struct.pack("<I", 0)


# --------------------------------------------------------------------------- #
# Happy-path parsing
# --------------------------------------------------------------------------- #
def test_parse_unicode_fields():
    data = build_lnk(
        target="C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe",
        args="-nop -w hidden",
        icon="C:\\Windows\\System32\\shell32.dll,27",
        workdir="C:\\Windows\\System32",
        name="Document",
    )

    info = parse_lnk(data)

    assert info.notes == []
    assert info.flags & IS_UNICODE
    assert info.show_command == 1
    assert info.target_path == "C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe"
    assert info.arguments == "-nop -w hidden"
    assert info.working_dir == "C:\\Windows\\System32"
    assert info.icon_location == "C:\\Windows\\System32\\shell32.dll,27"
    assert info.name == "Document"
    assert info.env_target == ""
    assert info.relative_path == ""


def test_parse_ansi_fields():
    data = build_lnk(
        target="C:\\Windows\\System32\\cmd.exe",
        args="/c calc",
        icon="C:\\Windows\\System32\\shell32.dll,1",
        workdir="C:\\Windows",
        name="Legacy",
        unicode=False,
    )

    info = parse_lnk(data)

    assert info.notes == []
    assert not info.flags & IS_UNICODE
    assert info.target_path == "C:\\Windows\\System32\\cmd.exe"
    assert info.arguments == "/c calc"
    assert info.working_dir == "C:\\Windows"
    assert info.icon_location == "C:\\Windows\\System32\\shell32.dll,1"
    assert info.name == "Legacy"


def test_link_info_header_0x1c_uses_ansi_fields():
    link_info = _link_info(local="C:\\Tools\\", suffix="run.exe", header_size=0x1C)
    info = parse_lnk(_header(HAS_LINK_INFO) + link_info + struct.pack("<I", 0))

    assert info.target_path == "C:\\Tools\\run.exe"
    assert info.notes == []


def test_link_info_header_0x24_uses_unicode_fields():
    link_info = _link_info(
        local="C:\\ANSI\\cmd.exe",
        unicode_local="C:\\Unicode\\cmd.exe",
        header_size=0x24,
    )
    info = parse_lnk(_header(HAS_LINK_INFO) + link_info + struct.pack("<I", 0))

    assert info.target_path == "C:\\Unicode\\cmd.exe"  # Unicode wins over ANSI
    assert info.notes == []


def test_link_info_unicode_common_suffix_is_appended():
    link_info = _link_info(
        unicode_local="C:\\Users\\Public\\",
        unicode_suffix="stage.exe",
        header_size=0x24,
    )
    info = parse_lnk(_header(HAS_LINK_INFO) + link_info + struct.pack("<I", 0))

    assert info.target_path == "C:\\Users\\Public\\stage.exe"


def test_link_info_ansi_common_suffix_is_appended():
    data = build_lnk(target="C:\\Users\\Public\\", target_suffix="stage.exe", unicode=False)
    info = parse_lnk(data)

    assert info.target_path == "C:\\Users\\Public\\stage.exe"


def test_idlist_is_skipped():
    idlist = b"\x14\x00\x1f\x50" + b"\x00" * 20
    data = build_lnk(
        idlist=idlist,
        target="C:\\Windows\\System32\\cmd.exe",
        args="/c calc",
    )

    info = parse_lnk(data)

    assert info.notes == []
    assert info.flags & HAS_LINK_TARGET_ID_LIST
    assert info.target_path == "C:\\Windows\\System32\\cmd.exe"
    assert info.arguments == "/c calc"


# --------------------------------------------------------------------------- #
# LinkTargetIDList (shell item list) parsing
# --------------------------------------------------------------------------- #
def test_idlist_only_target_path_and_heuristics():
    idlist = build_idlist([
        build_root_item(MY_COMPUTER_GUID),
        build_volume_item("C:\\"),
        build_file_item("WINDOW~1", long_name="Windows", is_dir=True),
        build_file_item("SYSTEM~1", long_name="System32", is_dir=True),
        build_file_item("CMD.EXE", long_name="cmd.exe"),
    ])
    data = build_lnk(idlist=idlist, args="/c calc")

    info = parse_lnk(data)

    assert info.notes == []
    assert info.target_path == ""
    assert info.env_target == ""
    assert info.idlist_path == "C:\\Windows\\System32\\cmd.exe"
    assert info.idlist_root_guid == ""  # My Computer contributes no diagnostics
    assert effective_target(info) == "C:\\Windows\\System32\\cmd.exe"
    assert "lolbin target" in lnk_suspicious_reasons(info)
    assert lnk_command_line(info).startswith("C:\\Windows\\System32\\cmd.exe")


def test_idlist_long_name_is_preferred_over_8_3_primary():
    idlist = build_idlist([
        build_volume_item("C:\\"),
        build_file_item("WINDOW~1", long_name="WindowsPowerShell", is_dir=True),
        build_file_item("V1~1.0", long_name="v1.0", is_dir=True),
        build_file_item("POWERS~1.EXE", long_name="powershell.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\WindowsPowerShell\\v1.0\\powershell.exe"


@pytest.mark.parametrize("version", [3, 7, 8, 9])
def test_idlist_extension_block_versions_place_the_long_name(version):
    idlist = build_idlist([
        build_volume_item("C:\\"),
        build_file_item("OLDNAME.EXE", long_name="NewName.exe", ext_version=version),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.notes == []
    assert info.idlist_path == "C:\\NewName.exe"


def test_idlist_without_extension_block_uses_primary_name():
    idlist = build_idlist([
        build_volume_item("C:\\"),
        build_file_item("cmd.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\cmd.exe"


def test_idlist_unicode_primary_name():
    idlist = build_idlist([
        build_volume_item("C:\\"),
        build_file_item("powershell.exe", unicode_primary=True),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\powershell.exe"
    assert info.notes == []


def test_idlist_network_location_is_a_root():
    idlist = build_idlist([
        build_network_item("\\\\server\\share"),
        build_file_item("x.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "\\\\server\\share\\x.exe"
    assert info.notes == []


def test_idlist_network_location_replaces_earlier_components():
    idlist = build_idlist([
        build_file_item("ignored.exe"),
        build_network_item("\\\\server\\share"),
        build_file_item("x.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "\\\\server\\share\\x.exe"


def test_idlist_other_root_guid_is_recorded_and_path_is_built():
    idlist = build_idlist([
        build_root_item(OTHER_ROOT_GUID),
        build_volume_item("D:\\"),
        build_file_item("Tools", is_dir=True),
        build_file_item("a.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_root_guid == OTHER_ROOT_GUID
    assert info.idlist_path == "D:\\Tools\\a.exe"


def test_idlist_volume_guid_item_is_noted_and_skipped():
    idlist = build_idlist([
        build_volume_guid_item(OTHER_ROOT_GUID),  # 0x2E: GUID, not a drive string
        build_file_item("WINDOW~1", long_name="Windows", is_dir=True),
        build_file_item("CMD.EXE", long_name="cmd.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.notes == ["volume shell item without drive letter (type 0x2E)"]
    assert info.idlist_path == "Windows\\cmd.exe"  # no garbage root, rest assembled


@pytest.mark.parametrize(("drive", "expected"), [
    ("C:", "C:\\x.exe"),
    ("C:\\", "C:\\x.exe"),
    ("d:", "d:\\x.exe"),
])
def test_idlist_volume_drive_letter_forms_are_accepted(drive, expected):
    idlist = build_idlist([
        build_volume_item(drive),
        build_file_item("x.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.notes == []
    assert info.idlist_path == expected


def test_idlist_unknown_item_type_is_noted_and_walk_continues():
    unknown = _shell_item(b"\x61\x00\x00\x00")
    idlist = build_idlist([
        build_volume_item("C:\\"),
        unknown,
        build_file_item("x.exe"),
    ])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert any("unsupported shell item type 0x61" in note for note in info.notes)
    assert info.idlist_path == "C:\\x.exe"


def test_effective_target_priority():
    info = LnkInfo(idlist_path="C:\\idlist.exe", relative_path="rel.exe")
    assert effective_target(info) == "C:\\idlist.exe"

    info.target_path = "C:\\target.exe"
    assert effective_target(info) == "C:\\target.exe"

    info.env_target = "%COMSPEC%"
    assert effective_target(info) == "%COMSPEC%"


def test_link_info_target_wins_over_idlist_target():
    idlist = build_idlist([
        build_volume_item("C:\\"),
        build_file_item("from-idlist.exe"),
    ])
    data = build_lnk(target="C:\\from-linkinfo.exe", idlist=idlist)

    info = parse_lnk(data)

    assert info.target_path == "C:\\from-linkinfo.exe"
    assert info.idlist_path == "C:\\from-idlist.exe"
    assert effective_target(info) == "C:\\from-linkinfo.exe"


def test_no_visible_target_is_not_flagged_when_idlist_path_is_set():
    info = LnkInfo(idlist_path="C:\\Tools\\a.exe", arguments="/c calc")

    assert lnk_suspicious_reasons(info) == []


# --------------------------------------------------------------------------- #
# Malformed LinkTargetIDList input
# --------------------------------------------------------------------------- #
def test_idlist_item_size_past_the_remaining_idlist_notes_and_stops():
    idlist = build_volume_item("C:\\") + struct.pack("<H", 0x100) + b"\x00\x00"

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\"
    assert any("past the end" in note for note in info.notes)


def test_idlist_item_size_one_terminates_with_a_note():
    idlist = struct.pack("<H", 1) + b"\x00\x00"

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == ""
    assert any("invalid shell item size 1" in note for note in info.notes)


def test_idlist_truncated_file_entry_keeps_the_partial_name():
    truncated = _shell_item(
        b"\x32\x00" + struct.pack("<IIH", 0, 0, 0) + b"ABC"
    )
    idlist = build_idlist([build_volume_item("C:\\"), truncated])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\ABC"
    assert any("not NUL-terminated" in note for note in info.notes)


def test_idlist_extension_block_long_name_offset_past_block_is_noted():
    header = struct.pack("<BBIIH", 0x32, 0, 0, 0, 0x20)
    block = struct.pack("<HHI", 8, 9, EXTENSION_BLOCK_SIGNATURE)
    item = _shell_item(header + b"OLD.EXE\x00" + block)
    idlist = build_idlist([build_volume_item("C:\\"), item])

    info = parse_lnk(build_lnk(idlist=idlist))

    assert info.idlist_path == "C:\\OLD.EXE"
    assert any("past the extension block" in note for note in info.notes)


def test_idlist_item_cap_is_enforced():
    unknown = _shell_item(b"\x61")
    idlist = build_idlist([unknown] * 1000)

    info = parse_lnk(build_lnk(idlist=idlist))

    assert any("shell item limit (64)" in note for note in info.notes)


def test_idlist_size_past_the_buffer_keeps_the_partial_path():
    items = build_volume_item("C:\\") + build_file_item("x.exe") + b"\x00\x00"
    data = _header(HAS_LINK_TARGET_ID_LIST) + struct.pack("<H", len(items) + 100) + items

    info = parse_lnk(data)

    assert info.idlist_path == "C:\\x.exe"
    assert any("truncated LinkTargetIDList" in note for note in info.notes)


def test_idlist_huge_unterminated_name_is_capped_and_fast():
    header = struct.pack("<BBIIH", 0x32, 0, 0, 0, 0x20)
    item = _shell_item(header + b"A" * (60 * 1024))
    idlist = build_idlist([build_volume_item("C:\\"), item])

    started = time.perf_counter()
    info = parse_lnk(build_lnk(idlist=idlist))
    elapsed = time.perf_counter() - started

    assert len(info.idlist_path) <= MAX_LNK_STRING_CHARS
    assert info.idlist_path.startswith("C:\\AAAA")
    assert info.notes
    assert elapsed < 2.0


def test_environment_variable_data_block_is_read_and_preferred():
    data = build_lnk(env_target="%COMSPEC%", args="/c calc")

    info = parse_lnk(data)

    assert info.notes == []
    assert info.env_target == "%COMSPEC%"
    assert info.target_path == ""
    assert lnk_command_line(info) == "%COMSPEC% /c calc"


def test_environment_variable_data_block_ansi_fallback():
    data = build_lnk(env_target="%TEMP%\\stage.exe", unicode=False)

    info = parse_lnk(data)

    assert info.notes == []
    assert info.env_target == "%TEMP%\\stage.exe"


def test_icon_environment_data_block_sets_icon_location():
    data = build_lnk(icon_block_target="%SystemRoot%\\System32\\shell32.dll,3")

    info = parse_lnk(data)

    assert info.notes == []
    assert info.icon_location == "%SystemRoot%\\System32\\shell32.dll,3"


def test_string_data_fields_keep_their_order():
    data = build_lnk(
        name="the name",
        relative_path="..\\..\\target.exe",
        workdir="C:\\Work",
        args="--flag",
        icon="C:\\Icons\\a.ico",
        unicode=True,
    )

    info = parse_lnk(data)

    assert info.notes == []
    assert (info.name, info.relative_path, info.working_dir, info.arguments, info.icon_location) == (
        "the name",
        "..\\..\\target.exe",
        "C:\\Work",
        "--flag",
        "C:\\Icons\\a.ico",
    )


# --------------------------------------------------------------------------- #
# lnk_command_line
# --------------------------------------------------------------------------- #
def test_lnk_command_line_prefers_environment_target():
    info = LnkInfo(
        env_target="%COMSPEC%",
        target_path="C:\\Windows\\System32\\cmd.exe",
        relative_path="..\\cmd.exe",
        arguments="/c whoami",
    )
    assert lnk_command_line(info) == "%COMSPEC% /c whoami"


def test_lnk_command_line_falls_back_to_target_and_relative_path():
    assert lnk_command_line(LnkInfo(target_path="C:\\a\\b.exe", arguments="-x")) == "C:\\a\\b.exe -x"
    assert lnk_command_line(LnkInfo(relative_path="..\\cmd.exe")) == "..\\cmd.exe"
    assert lnk_command_line(LnkInfo()) == ""


# --------------------------------------------------------------------------- #
# Hostile / malformed input
# --------------------------------------------------------------------------- #
def test_parse_truncated_header_never_raises():
    for data in (b"", b"\x4c\x00\x00\x00", _header(0)[:-1], b"\x00" * 10):
        info = parse_lnk(data)
        assert isinstance(info, LnkInfo)
        assert info.notes


def test_parse_wrong_clsid_never_raises():
    data = _header(HAS_LINK_INFO, clsid=b"\x00" * 16) + b"\x00" * 16

    info = parse_lnk(data)

    assert info.notes
    assert info.flags == 0
    assert info.target_path == ""


def test_parse_truncated_after_header_notes_each_cut():
    data = _header(HAS_LINK_INFO | HAS_NAME | HAS_ARGUMENTS)

    info = parse_lnk(data)

    assert info.notes
    assert info.target_path == ""
    assert info.name == ""
    assert info.arguments == ""


def test_count_characters_larger_than_buffer_is_truncated():
    data = _header(HAS_ARGUMENTS) + struct.pack("<H", 1000) + b"/c calc"

    info = parse_lnk(data)

    assert info.arguments == "/c calc"
    assert any("Arguments" in note for note in info.notes)


def test_unicode_count_larger_than_buffer_is_truncated():
    data = _header(HAS_ARGUMENTS | IS_UNICODE) + struct.pack("<H", 1000) + "ab".encode("utf-16-le") + b"\x00"

    info = parse_lnk(data)

    assert info.arguments == "ab"
    assert any("Arguments" in note for note in info.notes)


def test_link_info_size_past_the_end_is_noted():
    link_info = bytearray(_link_info(local="C:\\x\\cmd.exe", header_size=0x1C))
    struct.pack_into("<I", link_info, 0, len(link_info) + 4096)
    data = _header(HAS_LINK_INFO) + bytes(link_info)

    info = parse_lnk(data)

    assert any("past the end" in note for note in info.notes)
    assert info.target_path == "C:\\x\\cmd.exe"  # recoverable part is still parsed


def test_link_info_offset_past_the_end_is_noted():
    link_info = bytearray(_link_info(local="C:\\x\\cmd.exe", header_size=0x1C))
    struct.pack_into("<I", link_info, 0x10, 0xFFFF)  # LocalBasePathOffset
    data = _header(HAS_LINK_INFO) + bytes(link_info) + struct.pack("<I", 0)

    info = parse_lnk(data)

    assert info.target_path == ""
    assert any("past the end" in note for note in info.notes)


def test_invalid_link_info_header_size_still_parses_string_data():
    link_info = bytearray(_link_info(local="C:\\x\\cmd.exe", header_size=0x1C))
    struct.pack_into("<I", link_info, 4, 0x10)  # LinkInfoHeaderSize below 0x1C
    data = (
        _header(HAS_LINK_INFO | HAS_ARGUMENTS)
        + bytes(link_info)
        + _string_field("/c calc", unicode=False)
    )

    info = parse_lnk(data)

    assert any("LinkInfoHeaderSize" in note for note in info.notes)
    assert info.arguments == "/c calc"


def test_random_bytes_after_valid_header_never_raise():
    data = _header(HAS_LINK_INFO | HAS_NAME | HAS_ARGUMENTS) + b"\xff" * 64

    info = parse_lnk(data)

    assert isinstance(info, LnkInfo)
    assert info.notes


def test_random_buffer_never_raises():
    data = random.Random(1234).randbytes(2048)

    info = parse_lnk(data)

    assert isinstance(info, LnkInfo)
    assert info.notes


def test_non_bytes_input_never_raises():
    info = parse_lnk(None)  # type: ignore[arg-type]

    assert isinstance(info, LnkInfo)
    assert info.notes


def test_extra_data_blocks_are_capped():
    block = struct.pack("<II", 8, 0x12345678)  # unknown block, valid size
    data = _header(0) + block * 70

    info = parse_lnk(data)

    assert any("block limit" in note for note in info.notes)


def test_huge_argument_count_is_capped_and_fast():
    payload = b"A" * (4 * 1024 * 1024)  # 4 MB of argument data
    data = _header(HAS_ARGUMENTS) + struct.pack("<H", 0xFFFF) + payload

    started = time.perf_counter()
    info = parse_lnk(data)
    elapsed = time.perf_counter() - started

    assert len(info.arguments) == MAX_LNK_STRING_CHARS
    assert info.arguments == "A" * MAX_LNK_STRING_CHARS
    assert any("Arguments" in note for note in info.notes)
    assert elapsed < 2.0


# --------------------------------------------------------------------------- #
# Suspicion heuristics
# --------------------------------------------------------------------------- #
@pytest.mark.parametrize("name", [
    "cmd.exe",
    "PowerShell.exe",
    "pwsh.exe",
    "mshta.exe",
    "wscript.exe",
    "cscript.exe",
    "rundll32.exe",
    "regsvr32.exe",
    "msiexec.exe",
    "certutil.exe",
    "bitsadmin.exe",
    "forfiles.exe",
    "conhost.exe",
    "curl.exe",
    "schtasks.exe",
    "wmic.exe",
    "hh.exe",
])
def test_each_lolbin_target_is_flagged(name):
    assert lnk_suspicious_reasons(LnkInfo(target_path=f"C:\\Windows\\System32\\{name}")) == [
        "lolbin target"
    ]


@pytest.mark.parametrize("target", [
    "C:\\Windows\\notepad.exe",
    "C:\\Windows\\explorer.exe",
    "C:\\Python312\\python.exe",
    "C:\\Program Files\\App\\app.exe",
])
def test_benign_targets_are_not_flagged(target):
    assert lnk_suspicious_reasons(LnkInfo(target_path=target)) == []


def test_lolbin_detection_ignores_case_and_path_separator():
    assert lnk_suspicious_reasons(LnkInfo(target_path="C:/Windows/System32/CMD.EXE")) == [
        "lolbin target"
    ]
    assert lnk_suspicious_reasons(LnkInfo(target_path='"C:\\Windows\\System32\\cmd.exe"')) == [
        "lolbin target"
    ]


def test_lolbin_detection_uses_relative_path_and_env_target():
    assert lnk_suspicious_reasons(LnkInfo(relative_path="..\\..\\wscript.exe")) == ["lolbin target"]
    assert lnk_suspicious_reasons(LnkInfo(env_target="C:\\Windows\\System32\\mshta.exe")) == [
        "lolbin target"
    ]


def test_padded_arguments_leading_whitespace_is_flagged():
    args = " " * 100 + "/c calc"
    assert lnk_suspicious_reasons(LnkInfo(target_path="C:\\Windows\\notepad.exe", arguments=args)) == [
        "padded arguments"
    ]


def test_padded_arguments_counts_leading_newlines_and_cr():
    args = "\r\n" * 32 + "/c calc"  # 64 leading whitespace characters
    assert lnk_suspicious_reasons(LnkInfo(arguments=args, target_path="C:\\x\\a.exe")) == [
        "padded arguments"
    ]


@pytest.mark.parametrize(("length", "expected"), [(1024, []), (1025, ["padded arguments"])])
def test_padded_arguments_length_threshold(length, expected):
    info = LnkInfo(target_path="C:\\x\\a.exe", arguments="a" * length)
    assert lnk_suspicious_reasons(info) == expected


def test_short_normal_arguments_are_not_flagged():
    info = LnkInfo(target_path="C:\\x\\a.exe", arguments="--help -v")
    assert lnk_suspicious_reasons(info) == []


@pytest.mark.parametrize("extension", [
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png", ".rtf",
])
def test_document_icon_on_lolbin_target_is_flagged(extension):
    info = LnkInfo(
        target_path="C:\\Windows\\System32\\cmd.exe",
        icon_location=f"C:\\Users\\Public\\invoice{extension},0",
    )
    assert lnk_suspicious_reasons(info) == [
        "lolbin target",
        "document icon on executable target",
    ]


def test_document_icon_without_index_is_flagged():
    info = LnkInfo(target_path="C:\\Windows\\System32\\cmd.exe", icon_location="invoice.PDF")
    assert lnk_suspicious_reasons(info) == [
        "lolbin target",
        "document icon on executable target",
    ]


def test_document_icon_on_benign_target_is_not_flagged():
    info = LnkInfo(
        target_path="C:\\Windows\\notepad.exe",
        icon_location="C:\\Users\\Public\\invoice.pdf,0",
    )
    assert lnk_suspicious_reasons(info) == []


def test_non_document_icon_on_lolbin_target_adds_no_document_reason():
    info = LnkInfo(target_path="C:\\Windows\\System32\\cmd.exe", icon_location="C:\\Icons\\a.ico,2")
    assert lnk_suspicious_reasons(info) == ["lolbin target"]


def test_no_visible_target_requires_arguments():
    assert lnk_suspicious_reasons(LnkInfo(arguments="/c calc")) == ["no visible target"]
    assert lnk_suspicious_reasons(LnkInfo()) == []
    assert lnk_suspicious_reasons(LnkInfo(target_path="C:\\x\\a.exe", arguments="/c calc")) == []
    assert lnk_suspicious_reasons(LnkInfo(env_target="%COMSPEC%", arguments="/c calc")) == []


def test_reasons_are_ordered_and_deduplicated():
    info = LnkInfo(
        target_path="C:\\Windows\\System32\\cmd.exe",
        arguments=" " * 100 + "/c calc",
        icon_location="C:\\Users\\Public\\invoice.pdf,0",
    )

    reasons = lnk_suspicious_reasons(info)

    assert reasons == [
        "lolbin target",
        "padded arguments",
        "document icon on executable target",
    ]
    assert len(reasons) == len(set(reasons))
