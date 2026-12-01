"""Static, bounds-checked parsing of Windows Shell Link (.lnk, MS-SHLLINK) files.

Nothing in a sample is executed or resolved: environment variables stay literal
(``%COMSPEC%`` is never expanded) and no path is looked up on the host. Hostile input
is expected, so every length/offset is checked against the buffer, string fields are
capped and a malformed structure stops parsing with a note instead of raising.
"""

from __future__ import annotations

import logging
import re
import struct
import uuid
from dataclasses import dataclass, field

logger = logging.getLogger(__name__)

# Shell Link header (MS-SHLLINK 2.1): HeaderSize 0x4C followed by the fixed CLSID.
LNK_MAGIC = b"\x4c\x00\x00\x00"
LNK_CLSID = b"\x01\x14\x02\x00\x00\x00\x00\x00\xc0\x00\x00\x00\x00\x00\x00\x46"
LNK_HEADER_SIZE = 0x4C

# Hard limits for hostile samples (read at call time where it matters).
MAX_LNK_BYTES = 4 * 1024 * 1024
MAX_LNK_STRING_CHARS = 32768
MAX_EXTRA_BLOCKS = 64
MAX_SHELL_ITEMS = 64

# LinkFlags
HAS_LINK_TARGET_ID_LIST = 0x00000001
HAS_LINK_INFO = 0x00000002
HAS_NAME = 0x00000004
HAS_RELATIVE_PATH = 0x00000008
HAS_WORKING_DIR = 0x00000010
HAS_ARGUMENTS = 0x00000020
HAS_ICON_LOCATION = 0x00000040
IS_UNICODE = 0x00000080

# LinkInfo layout (offsets relative to the start of the LinkInfo structure).
_LINK_INFO_MIN_HEADER = 0x1C
_LINK_INFO_UNICODE_HEADER = 0x24
_LINK_INFO_LOCAL_BASE_OFFSET = 0x10
_LINK_INFO_COMMON_SUFFIX_OFFSET = 0x18
_LINK_INFO_LOCAL_BASE_UNICODE_OFFSET = 0x1C
_LINK_INFO_COMMON_SUFFIX_UNICODE_OFFSET = 0x20

# ExtraData blocks
_ENVIRONMENT_VARIABLE_DATA_BLOCK = 0xA0000001
_ICON_ENVIRONMENT_DATA_BLOCK = 0xA0000007
_TARGET_ANSI_SIZE = 260
_TARGET_UNICODE_SIZE = 520

# LinkTargetIDList / shell item structures (MS-SHLLINK 2.2 + Windows shell item formats).
_MY_COMPUTER_GUID = "{20d04fe0-3aea-1069-a2d8-08002b30309d}"
_ROOT_FOLDER_ITEM_MIN_BYTES = 18  # type + sort index + CLSID
_VOLUME_NAME_MAX_BYTES = 20
# Some 0x2x items (e.g. 0x2E) carry a GUID instead of a drive string.
_VOLUME_DRIVE_RE = re.compile(r"^[A-Za-z]:\\?$")
_FILE_ENTRY_HEADER_BYTES = 12  # type + unknown + file size + DOS time + attributes
_EXTENSION_BLOCK_SIGNATURE = b"\x04\x00\xef\xbe"
_EXTENSION_BLOCK_MIN_BYTES = 8  # size + version + signature
_CFSF_SIGNATURE = b"CFSF"
_UNSUPPORTED_DELEGATE_NOTE = "unsupported delegate item"

# Suspicion heuristics
LOLBIN_NAMES = frozenset({
    "cmd.exe",
    "powershell.exe",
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
})
DOCUMENT_ICON_EXTENSIONS = (
    ".pdf", ".doc", ".docx", ".xls", ".xlsx", ".txt", ".jpg", ".png", ".rtf",
)
LOLBIN_TARGET_REASON = "lolbin target"
PADDED_ARGUMENTS_REASON = "padded arguments"
DOCUMENT_ICON_REASON = "document icon on executable target"
NO_VISIBLE_TARGET_REASON = "no visible target"

_MAX_ARGUMENTS_CHARS = 1024
_MIN_PADDING_WHITESPACE = 64
_ICON_INDEX_RE = re.compile(r",\s*[+-]?\d+\s*$")

_STRING_DATA_FIELDS: tuple[tuple[int, str, str], ...] = (
    (HAS_NAME, "Name", "name"),
    (HAS_RELATIVE_PATH, "RelativePath", "relative_path"),
    (HAS_WORKING_DIR, "WorkingDir", "working_dir"),
    (HAS_ARGUMENTS, "Arguments", "arguments"),
    (HAS_ICON_LOCATION, "IconLocation", "icon_location"),
)


@dataclass
class LnkInfo:
    """Best-effort fields recovered from one Shell Link buffer."""

    flags: int = 0
    target_path: str = ""
    env_target: str = ""
    idlist_path: str = ""
    idlist_root_guid: str = ""
    name: str = ""
    relative_path: str = ""
    working_dir: str = ""
    arguments: str = ""
    icon_location: str = ""
    show_command: int = 0
    notes: list[str] = field(default_factory=list)


# --------------------------------------------------------------------------- #
# Bounds-checked readers
# --------------------------------------------------------------------------- #
def _u16(data: bytes, offset: int) -> int | None:
    """Reads a little-endian u16, or ``None`` when it is outside the buffer."""
    if offset < 0 or offset + 2 > len(data):
        return None
    return struct.unpack_from("<H", data, offset)[0]


def _u32(data: bytes, offset: int) -> int | None:
    """Reads a little-endian u32, or ``None`` when it is outside the buffer."""
    if offset < 0 or offset + 4 > len(data):
        return None
    return struct.unpack_from("<I", data, offset)[0]


def _decode(raw: bytes, unicode: bool) -> str:
    """Decodes shell-link string bytes (never raises)."""
    return raw.decode("utf-16-le" if unicode else "cp1252", errors="replace")


def _scan_nul_terminated(
    data: bytes, start: int, end: int, *, unicode: bool
) -> tuple[int, bool]:
    """Scans a NUL-terminated string; returns (content end offset, terminated)."""
    width = 2 if unicode else 1
    end = min(end, len(data))
    if start < 0 or start >= end:
        return max(start, 0), False
    # One extra code unit lets a string of exactly MAX_LNK_STRING_CHARS keep its terminator.
    window_end = min(end, start + (MAX_LNK_STRING_CHARS + 1) * width)
    index = start
    while index + width <= window_end:
        if unicode:
            if data[index] == 0 and data[index + 1] == 0:
                return index, True
        elif data[index] == 0:
            return index, True
        index += width
    content_end = min(index, start + MAX_LNK_STRING_CHARS * width)
    return content_end, False


def _read_nul_terminated(
    data: bytes,
    start: int,
    end: int,
    *,
    unicode: bool,
    label: str,
    notes: list[str],
) -> str:
    """Reads a NUL-terminated string inside ``[start, end)``, capped and noted."""
    end = min(end, len(data))
    if start < 0 or start >= end:
        return ""
    width = 2 if unicode else 1
    window_end = min(end, start + (MAX_LNK_STRING_CHARS + 1) * width)
    content_end, terminated = _scan_nul_terminated(data, start, end, unicode=unicode)
    if not terminated:
        if window_end < end:
            notes.append(f"{label} truncated to {MAX_LNK_STRING_CHARS} chars")
        else:
            notes.append(f"{label} is not NUL-terminated")
    return _decode(data[start:content_end], unicode)[:MAX_LNK_STRING_CHARS]


def _read_link_info_string(
    data: bytes,
    base: int,
    end: int,
    offset: int,
    *,
    unicode: bool,
    label: str,
    notes: list[str],
) -> str:
    """Reads one LinkInfo string at ``base + offset`` (offset 0 means absent)."""
    if offset == 0:
        return ""
    start = base + offset
    if start < base or start >= end:
        notes.append(f"{label} offset {offset:#x} past the end of LinkInfo")
        return ""
    return _read_nul_terminated(data, start, end, unicode=unicode, label=label, notes=notes)


def _read_counted_string(
    data: bytes,
    start: int,
    count: int,
    *,
    unicode: bool,
    label: str,
    notes: list[str],
) -> tuple[str, int]:
    """Reads a StringData field (u16 char count + chars, not NUL-terminated)."""
    width = 2 if unicode else 1
    available = max(0, len(data) - start)
    declared = count * width
    if declared <= available:
        end = start + declared
    else:
        end = start + available - (available % width)
        notes.append(
            f"{label} count {count} exceeds the remaining buffer; "
            f"truncated to {(end - start) // width} chars"
        )
    read_end = min(end, start + MAX_LNK_STRING_CHARS * width)
    text = _decode(data[start:read_end], unicode)
    if end - start > MAX_LNK_STRING_CHARS * width:
        notes.append(f"{label} truncated to {MAX_LNK_STRING_CHARS} chars")
    return text[:MAX_LNK_STRING_CHARS], end


# --------------------------------------------------------------------------- #
# Structures
# --------------------------------------------------------------------------- #
def _parse_link_info(data: bytes, start: int, info: LnkInfo) -> int:
    """Parses one LinkInfo structure; returns the offset right after it."""
    if start >= len(data):
        info.notes.append("missing LinkInfo")
        return len(data)
    size = _u32(data, start)
    if size is None:
        info.notes.append("truncated LinkInfo size")
        return len(data)
    if size < _LINK_INFO_MIN_HEADER:
        info.notes.append(f"invalid LinkInfoSize {size}")
        return len(data)
    end = start + size
    if end > len(data):
        info.notes.append("LinkInfo extends past the end of the buffer")
        end = len(data)
    if end - start < _LINK_INFO_MIN_HEADER:
        info.notes.append("truncated LinkInfo header")
        return end

    header_size = _u32(data, start + 4) or 0
    if header_size < _LINK_INFO_MIN_HEADER:
        info.notes.append(f"invalid LinkInfoHeaderSize {header_size}")
        return end

    local_offset = _u32(data, start + _LINK_INFO_LOCAL_BASE_OFFSET) or 0
    suffix_offset = _u32(data, start + _LINK_INFO_COMMON_SUFFIX_OFFSET) or 0
    unicode_available = header_size >= _LINK_INFO_UNICODE_HEADER
    unicode_local_offset = 0
    unicode_suffix_offset = 0
    if unicode_available:
        if start + _LINK_INFO_UNICODE_HEADER > end:
            info.notes.append("truncated LinkInfo Unicode offsets")
            unicode_available = False
        else:
            unicode_local_offset = _u32(data, start + _LINK_INFO_LOCAL_BASE_UNICODE_OFFSET) or 0
            unicode_suffix_offset = _u32(data, start + _LINK_INFO_COMMON_SUFFIX_UNICODE_OFFSET) or 0

    target = ""
    if unicode_available and (unicode_local_offset or unicode_suffix_offset):
        unicode_local = _read_link_info_string(
            data, start, end, unicode_local_offset,
            unicode=True, label="LocalBasePathUnicode", notes=info.notes,
        )
        unicode_suffix = _read_link_info_string(
            data, start, end, unicode_suffix_offset,
            unicode=True, label="CommonPathSuffixUnicode", notes=info.notes,
        )
        if unicode_local or unicode_suffix:
            target = unicode_local + unicode_suffix
    if not target:
        local = _read_link_info_string(
            data, start, end, local_offset,
            unicode=False, label="LocalBasePath", notes=info.notes,
        )
        suffix = _read_link_info_string(
            data, start, end, suffix_offset,
            unicode=False, label="CommonPathSuffix", notes=info.notes,
        )
        target = local + suffix
    if target:
        if len(target) > MAX_LNK_STRING_CHARS:
            info.notes.append(f"target path truncated to {MAX_LNK_STRING_CHARS} chars")
        info.target_path = target[:MAX_LNK_STRING_CHARS]
    return end


def _parse_string_data(data: bytes, start: int, info: LnkInfo) -> int:
    """Parses the StringData fields selected by LinkFlags; returns the next offset."""
    unicode = bool(info.flags & IS_UNICODE)
    offset = start
    for flag, label, attribute in _STRING_DATA_FIELDS:
        if not info.flags & flag:
            continue
        count = _u16(data, offset)
        if count is None:
            info.notes.append(f"truncated {label} count")
            return len(data)
        offset += 2
        value, offset = _read_counted_string(
            data, offset, count, unicode=unicode, label=label, notes=info.notes
        )
        setattr(info, attribute, value)
    return offset


def _parse_environment_block(
    data: bytes, start: int, end: int, signature: int, info: LnkInfo
) -> None:
    """Parses an EnvironmentVariableDataBlock/IconEnvironmentDataBlock payload."""
    if end - start < _TARGET_ANSI_SIZE + _TARGET_UNICODE_SIZE:
        info.notes.append("truncated environment data block")
    ansi_end = min(end, start + _TARGET_ANSI_SIZE)
    unicode_start = start + _TARGET_ANSI_SIZE
    unicode_end = min(end, unicode_start + _TARGET_UNICODE_SIZE)
    ansi = _read_nul_terminated(
        data, start, ansi_end, unicode=False, label="TargetAnsi", notes=info.notes
    )
    unicode_value = ""
    if unicode_start < end:
        unicode_value = _read_nul_terminated(
            data, unicode_start, unicode_end,
            unicode=True, label="TargetUnicode", notes=info.notes,
        )
    value = unicode_value or ansi
    if not value:
        return
    if signature == _ENVIRONMENT_VARIABLE_DATA_BLOCK:
        if not info.env_target:
            info.env_target = value
    elif not info.icon_location:
        info.icon_location = value


def _parse_extra_data(data: bytes, start: int, info: LnkInfo) -> None:
    """Parses ExtraData blocks until the terminal block or a hard cap."""
    offset = start
    blocks = 0
    while offset + 4 <= len(data):
        if blocks >= MAX_EXTRA_BLOCKS:
            info.notes.append(f"ExtraData block limit ({MAX_EXTRA_BLOCKS}) reached")
            return
        size = _u32(data, offset)
        if size is None or size < 4:
            if offset + 4 < len(data):
                info.notes.append("trailing data after the ExtraData terminal block")
            return  # terminal block (BlockSize < 4)
        if offset + 8 > len(data):
            info.notes.append("truncated ExtraData block header")
            return
        if size < 8:
            info.notes.append(f"invalid ExtraData block size {size}")
            return
        end = offset + size
        if end > len(data):
            info.notes.append(f"truncated ExtraData block (size {size})")
            return
        signature = _u32(data, offset + 4)
        if signature in (_ENVIRONMENT_VARIABLE_DATA_BLOCK, _ICON_ENVIRONMENT_DATA_BLOCK):
            _parse_environment_block(data, offset + 8, end, signature, info)
        blocks += 1
        offset = end
    if offset < len(data) and len(data) - offset < 4:
        info.notes.append("truncated ExtraData terminal block")


def _format_guid(raw: bytes) -> str:
    """Formats a 16-byte little-endian GUID as a canonical lowercase ``{...}`` string."""
    return "{" + str(uuid.UUID(bytes_le=bytes(raw))) + "}"


def _long_name_offset(version: int) -> int | None:
    """Returns the long-name offset inside a BEEF0004 extension block, when present."""
    if version >= 9:
        return 46
    if version == 8:
        return 42
    if version == 7:
        return 38
    if 3 <= version < 7:
        return 20
    return None


def _read_extension_long_name(
    data: bytes, start: int, end: int, info: LnkInfo, label: str = "long name"
) -> str:
    """Finds a BEEF0004 extension block in ``[start, end)`` and returns its long name."""
    position = start
    while position + 4 <= end:
        signature = data.find(_EXTENSION_BLOCK_SIGNATURE, position, end)
        if signature < 0:
            return ""
        position = signature + 1
        block_start = signature - 4
        if block_start < start:
            continue
        size = _u16(data, block_start)
        version = _u16(data, block_start + 2)
        if size is None or version is None or size < _EXTENSION_BLOCK_MIN_BYTES:
            info.notes.append("invalid shell item extension block")
            return ""
        block_end = block_start + size
        if block_end > end:
            info.notes.append("shell item extension block extends past the item")
            block_end = end
        name_offset = _long_name_offset(version)
        if name_offset is None:
            return ""
        name_start = block_start + name_offset
        if name_start >= block_end:
            info.notes.append(
                f"long name offset {name_offset} past the extension block"
            )
            return ""
        name = _read_nul_terminated(
            data, name_start, block_end, unicode=True, label=label, notes=info.notes
        )
        if name and name.isprintable():
            return name
        return ""
    return ""


def _parse_file_entry_item(
    data: bytes, start: int, end: int, info: LnkInfo
) -> tuple[str, str, bool]:
    """Parses a 0x30..0x3F file entry; returns (root, component, stop)."""
    if end - start < _FILE_ENTRY_HEADER_BYTES:
        info.notes.append("truncated file entry shell item")
        return "", "", True
    type_byte = data[start]
    unicode_name = bool(type_byte & 0x04)
    name_start = start + _FILE_ENTRY_HEADER_BYTES
    primary = _read_nul_terminated(
        data, name_start, end, unicode=unicode_name, label="shell item name", notes=info.notes
    )
    content_end, terminated = _scan_nul_terminated(data, name_start, end, unicode=unicode_name)
    name_end = content_end
    if terminated:
        name_end += 2 if unicode_name else 1
    if not unicode_name and (name_end - name_start) % 2:
        name_end += 1
    name_end = min(name_end, end)
    long_name = _read_extension_long_name(data, name_end, end, info) if name_end < end else ""
    if long_name and long_name.isprintable():
        return "", long_name, False
    return "", primary, False


def _parse_shell_item(data: bytes, start: int, end: int, info: LnkInfo) -> tuple[str, str, bool]:
    """Parses one shell item; returns ``(root, component, stop)``."""
    if start >= end:
        info.notes.append("empty shell item")
        return "", "", False
    type_byte = data[start]

    if type_byte == 0x1F:  # root folder
        if end - start < _ROOT_FOLDER_ITEM_MIN_BYTES:
            info.notes.append("truncated root folder shell item")
            return "", "", True
        guid = _format_guid(data[start + 2:start + 18])
        if guid != _MY_COMPUTER_GUID:
            info.idlist_root_guid = guid
        return "", "", False

    if 0x20 <= type_byte <= 0x2F:  # volume
        drive_end = min(end, start + 1 + _VOLUME_NAME_MAX_BYTES)
        drive = _read_nul_terminated(
            data, start + 1, drive_end, unicode=False, label="volume name", notes=info.notes
        )
        if not drive:
            info.notes.append("empty volume shell item")
            return "", "", False
        if not _VOLUME_DRIVE_RE.match(drive):
            info.notes.append(
                f"volume shell item without drive letter (type 0x{type_byte:02X})"
            )
            return "", "", False
        if not drive.endswith("\\"):
            drive += "\\"
        return drive, "", False

    if 0x30 <= type_byte <= 0x3F:  # file entry (0x31 directory, 0x32 file, ...)
        return _parse_file_entry_item(data, start, end, info)

    if 0x40 <= type_byte <= 0x4F:  # network location
        if end - start < 2:
            info.notes.append("truncated network location shell item")
            return "", "", True
        location = _read_nul_terminated(
            data, start + 2, end, unicode=False, label="network location", notes=info.notes
        )
        if not location:
            info.notes.append("empty network location shell item")
            return "", "", False
        return location, "", False

    if type_byte == 0x74:  # delegate item (UsersFilesFolder / CFSF)
        if _CFSF_SIGNATURE in data[start:end]:
            name = _read_extension_long_name(data, start, end, info, label="delegate long name")
            if name and name.isprintable():
                return "", name, False
        info.notes.append(_UNSUPPORTED_DELEGATE_NOTE)
        return "", "", False

    info.notes.append(f"unsupported shell item type 0x{type_byte:02X}")
    return "", "", False


def _assemble_idlist_path(root: str, components: list[str], notes: list[str]) -> str:
    """Joins the drive/network root and path components without doubled backslashes."""
    trimmed_components = [component.strip("\\") for component in components]
    trimmed_components = [component for component in trimmed_components if component]
    if root:
        if trimmed_components:
            path = "\\".join([root.rstrip("\\"), *trimmed_components])
        else:
            path = root
    else:
        path = "\\".join(trimmed_components)
    if len(path) > MAX_LNK_STRING_CHARS:
        notes.append(f"IDList path truncated to {MAX_LNK_STRING_CHARS} chars")
        path = path[:MAX_LNK_STRING_CHARS]
    return path


def _parse_idlist(data: bytes, start: int, end: int, info: LnkInfo) -> None:
    """Walks a LinkTargetIDList best-effort; malformed input stops the walk."""
    offset = start
    root = ""
    components: list[str] = []
    items = 0
    terminated = False
    stopped = False
    while offset + 2 <= end:
        size = _u16(data, offset)
        if size is None:
            info.notes.append("truncated shell item size")
            stopped = True
            break
        if size == 0:  # normal IDList terminator
            terminated = True
            break
        if size < 2:
            info.notes.append(f"invalid shell item size {size}")
            stopped = True
            break
        if items >= MAX_SHELL_ITEMS:
            info.notes.append(f"shell item limit ({MAX_SHELL_ITEMS}) reached")
            stopped = True
            break
        item_end = offset + size
        if item_end > end:
            info.notes.append(f"shell item size {size} extends past the end of the IDList")
            stopped = True
            break
        item_root, component, stop = _parse_shell_item(data, offset + 2, item_end, info)
        if item_root:
            root = item_root
            if 0x40 <= data[offset + 2] <= 0x4F:
                components.clear()  # a network location is a root: it replaces earlier parts
        elif component:
            components.append(component)
        items += 1
        offset = item_end
        if stop:
            stopped = True
            break
    if not terminated and not stopped:
        info.notes.append("LinkTargetIDList is not terminated")
    info.idlist_path = _assemble_idlist_path(root, components, info.notes)


def _parse(data: bytes, info: LnkInfo) -> None:
    """Walks the header, IDList, LinkInfo, StringData and ExtraData structures."""
    if len(data) < LNK_HEADER_SIZE:
        info.notes.append(f"truncated header ({len(data)} bytes)")
        return
    if data[:4] != LNK_MAGIC:
        info.notes.append("invalid header size")
        return
    if data[4:20] != LNK_CLSID:
        info.notes.append("invalid LinkCLSID")
        return

    info.flags = _u32(data, 0x14) or 0
    info.show_command = _u32(data, 0x3C) or 0

    offset = LNK_HEADER_SIZE
    if info.flags & HAS_LINK_TARGET_ID_LIST:
        idlist_size = _u16(data, offset)
        if idlist_size is None:
            info.notes.append("truncated LinkTargetIDList size")
            return
        offset += 2
        idlist_end = offset + idlist_size
        if idlist_end > len(data):
            info.notes.append("truncated LinkTargetIDList")
            _parse_idlist(data, offset, len(data), info)
            return
        _parse_idlist(data, offset, idlist_end, info)
        offset = idlist_end

    if info.flags & HAS_LINK_INFO:
        offset = _parse_link_info(data, offset, info)

    offset = _parse_string_data(data, offset, info)

    if offset < len(data):
        _parse_extra_data(data, offset, info)


def parse_lnk(data: bytes) -> LnkInfo:
    """Parses a Shell Link buffer as far as it is well-formed; never raises."""
    info = LnkInfo()
    try:
        buffer = bytes(data)
        if len(buffer) > MAX_LNK_BYTES:
            info.notes.append(f"input truncated to {MAX_LNK_BYTES} bytes")
            buffer = buffer[:MAX_LNK_BYTES]
        _parse(buffer, info)
    except Exception as exc:  # noqa: BLE001 - static parsing must never raise
        logger.warning("[lnk] parse aborted: %s", exc)
        info.notes.append(f"parser aborted: {exc}")
    return info


# --------------------------------------------------------------------------- #
# Derived values / suspicion heuristics
# --------------------------------------------------------------------------- #
def effective_target(info: LnkInfo) -> str:
    """Returns the target the shell would use (environment variable text stays literal)."""
    return info.env_target or info.target_path or info.idlist_path or info.relative_path


# Compatibility alias for the previous private helper.
_effective_target = effective_target


def _basename(path: str) -> str:
    """Returns the lowercased basename of a Windows or POSIX style path."""
    name = path.strip().strip("\"'").replace("\\", "/").rsplit("/", 1)[-1]
    return name.strip().strip("\"'").lower()


def _is_lolbin(info: LnkInfo) -> bool:
    """True when the effective target basename is a known LOLBin."""
    return _basename(effective_target(info)) in LOLBIN_NAMES


def _arguments_are_padded(arguments: str) -> bool:
    """Detects the Properties-dialog hiding trick (huge or whitespace-padded args)."""
    if len(arguments) > _MAX_ARGUMENTS_CHARS:
        return True
    leading = 0
    for char in arguments:
        if not char.isspace():
            break
        leading += 1
        if leading >= _MIN_PADDING_WHITESPACE:
            return True
    return False


def _icon_is_document(icon_location: str) -> bool:
    """True when the icon points at a document file (``",N"`` index stripped)."""
    icon = _ICON_INDEX_RE.sub("", icon_location.strip().lower())
    return icon.endswith(DOCUMENT_ICON_EXTENSIONS)


def lnk_command_line(info: LnkInfo) -> str:
    """Returns the effective command line (target plus arguments); never resolved."""
    return f"{_effective_target(info)} {info.arguments}".strip()


def lnk_suspicious_reasons(info: LnkInfo) -> list[str]:
    """Returns deterministic, ordered, deduplicated suspicion labels for a link."""
    lolbin = _is_lolbin(info)
    reasons: list[str] = []
    if lolbin:
        reasons.append(LOLBIN_TARGET_REASON)
    if _arguments_are_padded(info.arguments):
        reasons.append(PADDED_ARGUMENTS_REASON)
    if lolbin and _icon_is_document(info.icon_location):
        reasons.append(DOCUMENT_ICON_REASON)
    if (
        not info.target_path
        and not info.env_target
        and not info.idlist_path
        and not info.relative_path
        and info.arguments
    ):
        reasons.append(NO_VISIBLE_TARGET_REASON)
    return list(dict.fromkeys(reasons))
