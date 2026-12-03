"""Container detection and safe extraction for installer/archive samples (7-Zip CLI only).

Samples are never executed: 7-Zip is only asked to list or unpack an archive into a
temporary directory. Extracted members are handled defensively (symlinks and special
files are skipped, executable bits are stripped, paths escaping the destination are
ignored) and classified by magic bytes / extension for static analysis.
"""

from __future__ import annotations

import hashlib
import logging
import math
import os
import stat
import subprocess
from collections import Counter
from dataclasses import dataclass

logger = logging.getLogger(__name__)

# Lowercase 7-Zip "Type" values that describe a real container. "pe" (a PE resource
# section) and "" are deliberately not containers.
CONTAINER_TYPES = frozenset({"nsis", "7z", "zip", "rar", "rar5", "cab", "inno"})
MAX_TOTAL_BYTES = int(os.environ.get("CROWBAR_CONTAINER_MAX_BYTES", str(300 * 1024 * 1024)))
MAX_MEMBERS = int(os.environ.get("CROWBAR_CONTAINER_MAX_FILES", "200"))
EXTRACT_TIMEOUT = int(os.environ.get("CROWBAR_CONTAINER_TIMEOUT", "300"))
ENCRYPTED_MIN_BYTES = 64 * 1024
ENCRYPTED_MIN_ENTROPY = 7.2
RUNTIME_NAME_PREFIXES = ("msvcp", "vcruntime", "ucrtbase", "api-ms-win-", "concrt", "mfc", "msvcr",
                         "libgcc", "libstdc++", "libwinpthread", "qt5", "qt6")

LIST_TIMEOUT = 60
ENTROPY_MAX_BYTES = 32 * 1024 * 1024
SCRIPT_EXTENSIONS = frozenset({".ps1", ".vbs", ".js", ".jse", ".vbe", ".hta", ".bat", ".cmd", ".sh", ".py", ".nsi"})
# Partial extraction (archive over the count/size limits): entries are chosen from the listing
# by name. Executable-looking names first, then scripts; a few slots are reserved for the
# largest other entries so an encrypted payload blob is not skipped.
EXECUTABLE_EXTENSIONS = frozenset({".exe", ".dll", ".sys", ".scr", ".ocx", ".cpl", ".com", ".so", ".elf", ".bin", ""})
LARGE_DATA_SLOTS = 20
PARTIAL_EXTRACTION_KIND = "partial_extraction"

_CHUNK_SIZE = 1024 * 1024
_MAGIC_READ_BYTES = 4096
_ENTRY_SEPARATOR = "----------"
# A dummy password makes encrypted archives fail fast instead of prompting for input.
_DUMMY_PASSWORD = "-pcrowbar-no-password"
_ERROR_PREFIX = "container: "


@dataclass
class ContainerListing:
    archive_type: str              # lowercase 7z Type, "" if not an archive
    entries: list[dict]            # {"path": str, "size": int, "folder": bool, "encrypted": bool}
    error: str = ""


@dataclass
class Member:
    name: str        # path relative to the extraction root, "/"-separated
    path: str        # absolute path on disk (inside the extraction dir)
    size: int
    kind: str        # "pe" | "elf" | "script" | "data"
    sha256: str
    entropy: float   # Shannon entropy over the whole file (bits/byte), 0.0 for empty
    runtime: bool    # basename (lowercase) starts with one of RUNTIME_NAME_PREFIXES


def _run_tool(cmd: list[str], timeout: int, cwd: str | None = None) -> subprocess.CompletedProcess[str] | None:
    """Runs an external tool; returns the result only if ``returncode == 0``, otherwise ``None``.

    Missing binaries, timeouts and non-zero exits are logged; this never raises.
    """
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            cwd=cwd,
            check=False,
        )
    except subprocess.TimeoutExpired:
        logger.warning("[container] %s did not finish within %d seconds (timeout)", cmd[0], timeout)
        return None
    except FileNotFoundError as exc:
        logger.warning("[container] %s not found: %s", cmd[0], exc)
        return None
    except Exception as exc:  # noqa: BLE001 - the analysis workflow must never crash
        logger.warning("[container] %s could not be run: %s: %s", cmd[0], type(exc).__name__, exc)
        return None

    if proc.returncode != 0:
        tail = (proc.stderr.strip() or proc.stdout.strip() or "no output")[-300:]
        logger.warning("[container] %s exited with code %s: %s", cmd[0], proc.returncode, tail)
        return None
    return proc


def _parse_listing(stdout: str) -> tuple[str, list[dict]]:
    """Parses ``7z l -slt`` output into ``(archive_type, entries)``.

    The header block (before the ``----------`` separator) carries the archive ``Type``;
    every block after the separator describes one entry.
    """
    archive_type = ""
    entries: list[dict] = []
    in_entries = False
    block: dict[str, str] = {}

    def flush() -> None:
        if not block:
            return
        path = block.get("Path", "").strip()
        if path:
            try:
                size = int(block.get("Size", "0").strip())
            except ValueError:
                size = 0
            attributes = block.get("Attributes", "").strip()
            folder = block.get("Folder", "").strip() == "+" or attributes.startswith("D")
            encrypted = block.get("Encrypted", "").strip() == "+"
            entries.append({"path": path, "size": max(size, 0), "folder": folder, "encrypted": encrypted})
        block.clear()

    for line in stdout.splitlines():
        stripped = line.strip()
        if not in_entries:
            if stripped.startswith(_ENTRY_SEPARATOR):
                in_entries = True
                continue
            # Nested archives (an NSIS installer is "Type = PE" then "Type = Nsis") list one
            # header block per level, outermost first: the last Type is the archive 7-Zip opens.
            key, sep, value = line.partition(" = ")
            if sep and key.strip() == "Type":
                archive_type = value.strip().lower()
            continue
        if not stripped:
            flush()
            continue
        key, sep, value = line.partition(" = ")
        if sep:
            block[key.strip()] = value
    flush()
    return archive_type, entries


def list_container(file_path: str) -> ContainerListing:
    """Lists an archive with ``7z l -slt``; never raises."""
    try:
        proc = _run_tool(["7z", "l", "-slt", _DUMMY_PASSWORD, file_path], LIST_TIMEOUT)
        if proc is None:
            return ContainerListing("", [], "7-Zip listing failed (missing tool, timeout or non-zero exit)")
        archive_type, entries = _parse_listing(proc.stdout or "")
        if not archive_type:
            return ContainerListing("", [], "could not parse the archive type from the 7-Zip listing")
        return ContainerListing(archive_type, entries)
    except Exception as exc:  # noqa: BLE001 - the analysis workflow must never crash
        logger.warning("[container] listing failed: %s: %s", type(exc).__name__, exc)
        return ContainerListing("", [], f"listing failed: {type(exc).__name__}: {exc}")


def is_container(listing: ContainerListing) -> bool:
    """``True`` only for a known container type with members and no encrypted entry."""
    if listing.archive_type not in CONTAINER_TYPES:
        return False
    if not any(not entry.get("folder") for entry in listing.entries):
        return False
    return not any(entry.get("encrypted") for entry in listing.entries)


def _is_runtime_name(name: str) -> bool:
    basename = name.rsplit("/", 1)[-1].lower()
    return basename.startswith(RUNTIME_NAME_PREFIXES)


def _member_extension(name: str) -> str:
    basename = name.rsplit("/", 1)[-1]
    return os.path.splitext(basename)[1].lower()


def _classify_kind(name: str, head: bytes) -> str:
    if head.startswith(b"MZ"):
        return "pe"
    if head.startswith(b"\x7fELF"):
        return "elf"
    if head.startswith(b"#!") or head.startswith(b"\xef\xbb\xbf#!"):
        return "script"
    if _member_extension(name) in SCRIPT_EXTENSIONS:
        return "script"
    return "data"


def _entropy_from_counts(counts: list[int], total: int) -> float:
    if total <= 0:
        return 0.0
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def shannon_entropy(path: str) -> float:
    """Shannon entropy (bits/byte) of a file, capped at the first 32 MiB; 0.0 on error/empty."""
    counts = [0] * 256
    total = 0
    try:
        with open(path, "rb") as fh:
            while total < ENTROPY_MAX_BYTES:
                chunk = fh.read(min(_CHUNK_SIZE, ENTROPY_MAX_BYTES - total))
                if not chunk:
                    break
                total += len(chunk)
                for value, count in Counter(chunk).items():
                    counts[value] += count
    except OSError as exc:
        logger.warning("[container] could not read %s for entropy: %s", path, exc)
        return 0.0
    return _entropy_from_counts(counts, total)


def _digest_and_entropy(path: str) -> tuple[str, float]:
    """Returns ``(sha256_hex, entropy)`` in one pass; entropy covers the first 32 MiB."""
    sha = hashlib.sha256()
    counts = [0] * 256
    total = 0
    try:
        with open(path, "rb") as fh:
            while True:
                chunk = fh.read(_CHUNK_SIZE)
                if not chunk:
                    break
                sha.update(chunk)
                if total < ENTROPY_MAX_BYTES:
                    part = chunk[:ENTROPY_MAX_BYTES - total]
                    total += len(part)
                    for value, count in Counter(part).items():
                        counts[value] += count
    except OSError as exc:
        logger.warning("[container] could not read %s: %s", path, exc)
        return "", 0.0
    return sha.hexdigest(), _entropy_from_counts(counts, total)


def _build_member(path: str, name: str, size: int) -> Member:
    head = b""
    try:
        with open(path, "rb") as fh:
            head = fh.read(_MAGIC_READ_BYTES)
    except OSError as exc:
        logger.warning("[container] could not read the first bytes of %s: %s", name, exc)
    sha256, entropy = _digest_and_entropy(path)
    return Member(
        name=name,
        path=path,
        size=size,
        kind=_classify_kind(name, head),
        sha256=sha256,
        entropy=entropy,
        runtime=_is_runtime_name(name),
    )


def _relative_name(path: str, root: str) -> str:
    return os.path.relpath(path, root).replace(os.sep, "/")


def _is_symlink(path: str) -> bool:
    try:
        return stat.S_ISLNK(os.lstat(path).st_mode)
    except OSError:
        return False


def _collect_members(dest_dir: str, errors: list[str]) -> list[Member]:
    """Walks the extraction root and turns safe regular files into :class:`Member` objects."""
    members: list[Member] = []
    if not os.path.isdir(dest_dir):
        return members
    root_real = os.path.realpath(dest_dir)

    for root, dirnames, filenames in os.walk(dest_dir, followlinks=False):
        for dirname in list(dirnames):
            dir_path = os.path.join(root, dirname)
            if _is_symlink(dir_path):
                errors.append(_ERROR_PREFIX + f"skipped symlinked directory {_relative_name(dir_path, dest_dir)}")
                dirnames.remove(dirname)

        for filename in filenames:
            path = os.path.join(root, filename)
            rel = _relative_name(path, dest_dir)
            try:
                st = os.lstat(path)
            except OSError as exc:
                errors.append(_ERROR_PREFIX + f"could not stat {rel}: {exc}")
                continue

            if stat.S_ISLNK(st.st_mode):
                errors.append(_ERROR_PREFIX + f"skipped symlink {rel}")
                continue
            if not stat.S_ISREG(st.st_mode):
                errors.append(_ERROR_PREFIX + f"skipped non-regular file {rel}")
                continue

            real = os.path.realpath(path)
            if real != root_real and not real.startswith(root_real + os.sep):
                errors.append(_ERROR_PREFIX + f"skipped file outside the extraction directory {rel}")
                continue

            try:
                os.chmod(path, 0o600)
            except OSError as exc:
                errors.append(_ERROR_PREFIX + f"could not remove executable bits from {rel}: {exc}")

            members.append(_build_member(path, rel, st.st_size))

    return members


def extract_container(
    file_path: str, dest_dir: str, listing: ContainerListing, notes: list[str] | None = None
) -> tuple[list[Member], list[str]]:
    """Safely extracts an archive into ``dest_dir`` and classifies the extracted files.

    Refuses (with a prefixed error and no extraction) on a failed listing, an unsupported
    type or encrypted entries. Over the member count / total size limits only the entries
    chosen by :func:`select_entries` are extracted and a note is added to ``notes`` (a scope
    reduction, not a tool failure). Never raises.
    """
    errors: list[str] = []

    if listing.error:
        errors.append(_ERROR_PREFIX + f"listing failed: {listing.error}")
        return [], errors
    if listing.archive_type not in CONTAINER_TYPES:
        errors.append(_ERROR_PREFIX + f"unsupported container type {listing.archive_type!r}; not extracting")
        return [], errors
    if any(entry.get("encrypted") for entry in listing.entries):
        errors.append(_ERROR_PREFIX + "archive contains encrypted entries; not extracting")
        return [], errors

    files = [entry for entry in listing.entries if not entry.get("folder")]
    total_bytes = sum(int(entry.get("size") or 0) for entry in files)
    selected: list[dict] | None = None
    if len(files) > MAX_MEMBERS or total_bytes > MAX_TOTAL_BYTES:
        # Over the limits: extract a chosen subset instead of nothing, so padding an archive
        # with many (or huge) files cannot hide its executables from the analysis.
        selected = select_entries(files, MAX_MEMBERS, MAX_TOTAL_BYTES)
        if notes is not None:
            notes.append(
                f"partial extraction: {len(selected)} of {len(files)} entries "
                f"({sum(int(e.get('size') or 0) for e in selected)} of {total_bytes} bytes; limits "
                f"CROWBAR_CONTAINER_MAX_FILES={MAX_MEMBERS}, CROWBAR_CONTAINER_MAX_BYTES={MAX_TOTAL_BYTES})"
            )
        if not selected:
            errors.append(_ERROR_PREFIX + "no entry fits the extraction limits; not extracting")
            return [], errors

    try:
        os.makedirs(dest_dir, exist_ok=True)
    except OSError as exc:
        errors.append(_ERROR_PREFIX + f"could not create the extraction directory: {exc}")
        return [], errors

    cmd = ["7z", "x", "-y", "-bd", _DUMMY_PASSWORD, f"-o{dest_dir}", file_path]
    if selected is not None:
        # Names come from the archive (attacker-controlled): pass them in a list file with
        # wildcard matching disabled (-spd); a list file entry is never parsed as a switch.
        list_path = dest_dir.rstrip("/\\") + ".list"
        try:
            with open(list_path, "w", encoding="utf-8") as fh:
                fh.write("".join(entry["path"] + "\n" for entry in selected))
        except OSError as exc:
            errors.append(_ERROR_PREFIX + f"could not write the extraction list: {exc}")
            return [], errors
        cmd = ["7z", "x", "-y", "-bd", "-spd", "-scsUTF-8", _DUMMY_PASSWORD, f"-o{dest_dir}",
               file_path, f"@{list_path}"]
    if _run_tool(cmd, EXTRACT_TIMEOUT) is None:
        errors.append(_ERROR_PREFIX + "7-Zip extraction failed (missing tool, timeout or non-zero exit)")

    try:
        members = _collect_members(dest_dir, errors)
    except Exception as exc:  # noqa: BLE001 - the analysis workflow must never crash
        logger.warning("[container] walking %s failed: %s: %s", dest_dir, type(exc).__name__, exc)
        errors.append(_ERROR_PREFIX + f"walking the extraction directory failed: {type(exc).__name__}: {exc}")
        members = []

    members.sort(key=lambda member: member.name)
    return members, errors


def _entry_rank(entry: dict) -> int:
    extension = _member_extension(str(entry.get("path") or ""))
    if extension in EXECUTABLE_EXTENSIONS:
        return 0
    if extension in SCRIPT_EXTENSIONS:
        return 1
    return 2


def select_entries(entries: list[dict], max_files: int, max_bytes: int) -> list[dict]:
    """Chooses listing entries to extract when an archive is over the limits.

    The ``LARGE_DATA_SLOTS`` largest other entries are taken first (an encrypted payload is
    usually the biggest data file), then executable-looking names, then scripts, each by
    size (largest first). Entries that would exceed ``max_bytes`` are skipped. Deterministic.
    """
    # A control character (newline) in a name would split it in the 7-Zip list file.
    files = [entry for entry in entries
             if not entry.get("folder") and entry.get("path")
             and not any(ord(ch) < 32 for ch in str(entry["path"]))]

    def size(entry: dict) -> int:
        return int(entry.get("size") or 0)

    by_size = sorted(files, key=lambda e: (-size(e), str(e["path"])))
    large_data = [e for e in by_size if _entry_rank(e) == 2][:min(LARGE_DATA_SLOTS, max_files)]
    ordered = large_data + [e for e in sorted(files, key=lambda e: (_entry_rank(e), -size(e), str(e["path"])))
                            if _entry_rank(e) < 2]

    chosen: list[dict] = []
    used = 0
    for entry in ordered:
        if len(chosen) >= max_files:
            break
        if used + size(entry) > max_bytes:
            continue
        chosen.append(entry)
        used += size(entry)
    return chosen


def select_members(members: list[Member], max_analyzed: int) -> list[Member]:
    """Picks up to ``max_analyzed`` PE/ELF members, executables first and runtime DLLs last."""
    if max_analyzed <= 0:
        return []
    candidates = [member for member in members if member.kind in ("pe", "elf")]
    candidates.sort(
        key=lambda member: (
            member.runtime,
            _member_extension(member.name) not in ("", ".exe"),
            -member.size,
            member.name,
        )
    )
    return candidates[:max_analyzed]


def encrypted_blobs(members: list[Member]) -> list[Member]:
    """Returns data members large and random enough to look like an encrypted payload."""
    return [
        member
        for member in members
        if member.kind == "data"
        and member.size >= ENCRYPTED_MIN_BYTES
        and member.entropy >= ENCRYPTED_MIN_ENTROPY
    ]
