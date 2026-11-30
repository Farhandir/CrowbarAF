"""Unpack helpers: Python (.pyc), .NET and UPX extraction via external tools."""

from __future__ import annotations

import logging
import os
import re
import struct
import subprocess
import tempfile

logger = logging.getLogger(__name__)

UPX_TIMEOUT_SECONDS = int(os.environ.get("CROWBAR_UPX_TIMEOUT", "60"))
UPX_REPAIR_MAX_BYTES = 64 * 1024 * 1024
UNPACKED_SUFFIX = ".unpacked"
CLEAN_SUFFIX = ".clean"  # de4dot output
PYTHON_TOOL_TIMEOUT_SECONDS = 60  # pyinstxtractor, pycdc/decompyle3
DOTNET_TOOL_TIMEOUT_SECONDS = 60  # de4dot
DOTNET_DECOMPILE_TIMEOUT_SECONDS = 120  # ilspycmd (large assemblies take longer)


def _run_tool(cmd: list[str], timeout: int, cwd: str | None = None) -> subprocess.CompletedProcess[str] | None:
    """Runs an external tool. Returns the result only if ``returncode == 0``; otherwise ``None``.

    If the tool is missing, times out or exits with a non-zero code, the error is logged;
    it never raises.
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
        logger.warning("[unpack] %s did not finish within %d seconds (timeout)", cmd[0], timeout)
        return None
    except FileNotFoundError as exc:
        logger.warning("[unpack] %s not found: %s", cmd[0], exc)
        return None
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        logger.warning("[unpack] %s could not be run: %s: %s", cmd[0], type(exc).__name__, exc)
        return None

    if proc.returncode != 0:
        tail = (proc.stderr.strip() or proc.stdout.strip() or "no output")[-300:]
        logger.warning("[unpack] %s exited with code %s: %s", cmd[0], proc.returncode, tail)
        return None
    return proc


def _find_main_pyc(extracted_dir: str, exe_stem: str, extractor_stdout: str) -> str | None:
    """Finds the application's main ``.pyc`` file in the pyinstxtractor output folder.

    Order: (1) one matching the exe name, (2) the one pyinstxtractor reports as the
    "Possible entry point", (3) the largest application .pyc. PyInstaller's own
    ``pyi*`` helper scripts are always excluded.
    """
    try:
        names = sorted(
            n
            for n in os.listdir(extracted_dir)
            if n.lower().endswith(".pyc")
            and not n.lower().startswith("pyi")
            and os.path.isfile(os.path.join(extracted_dir, n))
        )
    except OSError:
        return None

    for name in names:
        if os.path.splitext(name)[0].lower() == exe_stem.lower():
            return os.path.join(extracted_dir, name)
    for match in re.finditer(r"Possible entry point:\s*(\S+\.pyc)", extractor_stdout):
        if match.group(1) in names:
            return os.path.join(extracted_dir, match.group(1))
    if names:
        return os.path.join(extracted_dir, max(names, key=lambda n: os.path.getsize(os.path.join(extracted_dir, n))))
    return None


def _decompile_pyc(pyc_path: str) -> str:
    """Converts a .pyc to Python source with ``pycdc``, falling back to ``decompyle3``; else ``""``."""
    for tool in ("pycdc", "decompyle3"):
        proc = _run_tool([tool, pyc_path], PYTHON_TOOL_TIMEOUT_SECONDS)
        if proc is not None and proc.stdout.strip():
            return proc.stdout
    return ""


def _extract_python_source(file_path: str) -> str:
    """Extracts the main script's Python source from a PyInstaller exe; ``""`` on failure."""
    temp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
    try:
        abs_path = os.path.abspath(file_path)
        # pyinstxtractor writes its output into the working directory: keep it away from the original file
        proc = _run_tool(["pyinstxtractor", abs_path], PYTHON_TOOL_TIMEOUT_SECONDS, cwd=temp.name)
        if proc is None:
            return ""

        base = os.path.basename(abs_path)
        extracted_dir = os.path.join(temp.name, base + "_extracted")
        if not os.path.isdir(extracted_dir):
            logger.warning("[unpack_python_node] pyinstxtractor output folder not found: %s", extracted_dir)
            return ""

        pyc_path = _find_main_pyc(extracted_dir, os.path.splitext(base)[0], proc.stdout)
        if pyc_path is None:
            logger.warning("[unpack_python_node] main .pyc file not found")
            return ""
        return _decompile_pyc(pyc_path)
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        logger.warning("[unpack_python_node] unexpected error: %s: %s", type(exc).__name__, exc)
        return ""
    finally:
        temp.cleanup()


def _extract_dotnet_source(file_path: str) -> str:
    """Cleans with de4dot and produces C# source with ilspycmd; ``""`` on failure."""
    clean_path = file_path + CLEAN_SUFFIX
    try:
        if os.path.exists(clean_path):
            os.remove(clean_path)  # leftover output from a previous run

        # de4dot is best effort: if it is missing, fails or writes nothing, decompile the original
        # assembly. Obfuscated C# is still far better input than Ghidra disassembling MSIL as x86.
        target = file_path
        if _run_tool(["de4dot", file_path, "-o", clean_path], DOTNET_TOOL_TIMEOUT_SECONDS) is None:
            logger.warning("[unpack_dotnet_node] de4dot unavailable/failed; decompiling original assembly")
        elif not os.path.isfile(clean_path):
            logger.warning("[unpack_dotnet_node] de4dot did not produce an output file; using original")
        else:
            target = clean_path

        # Note: ``-p`` (project mode) requires ``-o <folder>``; stdout mode emits a single C# file.
        proc = _run_tool(["ilspycmd", target], DOTNET_DECOMPILE_TIMEOUT_SECONDS)
        return proc.stdout if proc is not None and proc.stdout.strip() else ""
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        logger.warning("[unpack_dotnet_node] unexpected error: %s: %s", type(exc).__name__, exc)
        return ""
    finally:
        # Do not leave artifacts next to the original sample (not needed since file_path is unchanged)
        try:
            if os.path.exists(clean_path):
                os.remove(clean_path)
        except OSError:
            pass


def _run_upx_unpack(src: str, dst: str) -> bool:
    """Runs ``upx -d -o <dst> <src>``; returns ``True`` on success. Never raises on error."""
    try:
        # UPX refuses to overwrite an existing output file; clean up leftovers from a previous run
        if os.path.exists(dst):
            os.remove(dst)

        proc = subprocess.run(
            ["upx", "-d", "-o", dst, src],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=UPX_TIMEOUT_SECONDS,
            check=False,
        )
        if proc.returncode == 0 and os.path.isfile(dst):
            return True
        stderr = (proc.stderr.strip() or proc.stdout.strip() or "no output")[-300:]
        msg = f"upx exited with code {proc.returncode} (or the output file is missing): {stderr}"
    except subprocess.TimeoutExpired:
        msg = f"upx did not finish within {UPX_TIMEOUT_SECONDS} seconds (timeout)"
    except FileNotFoundError as exc:
        msg = f"upx not found: {exc}"
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        msg = f"unexpected error while running upx: {type(exc).__name__}: {exc}"

    logger.warning("[unpack_native_node] %s; continuing with the original file", msg)
    # Do not leave a partial output behind
    try:
        if os.path.exists(dst):
            os.remove(dst)
    except OSError:
        pass
    return False


def _elf_upx_offsets(data: bytearray) -> tuple[str, int, int] | None:
    """Returns ``(struct endian prefix, l_info offset, p_info offset)`` for a UPX ELF; else ``None``."""
    if len(data) < 16 or bytes(data[:4]) != b"\x7fELF":
        return None

    ei_class, ei_data = data[4], data[5]
    if ei_data == 1:
        endian = "<"
    elif ei_data == 2:
        endian = ">"
    else:
        return None

    try:
        if ei_class == 1:  # ELF32
            e_phoff = struct.unpack_from(endian + "I", data, 0x1C)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 0x2A)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 0x2C)[0]
        elif ei_class == 2:  # ELF64
            e_phoff = struct.unpack_from(endian + "Q", data, 0x20)[0]
            e_phentsize = struct.unpack_from(endian + "H", data, 0x36)[0]
            e_phnum = struct.unpack_from(endian + "H", data, 0x38)[0]
        else:
            return None
    except struct.error:
        return None

    l_info_off = e_phoff + e_phnum * e_phentsize
    # l_info (12 bytes) must be inside the file; p_info directly follows it
    if l_info_off + 12 + 12 > len(data):
        return None
    return endian, l_info_off, l_info_off + 12


def repair_upx_elf(src: str, dst: str) -> list[str]:
    """Repairs a tampered UPX-packed ELF in a copy and writes it to ``dst``.

    Handles appended data after the UPX trailer, a replaced ``UPX!`` magic and zeroed
    ``p_filesize``/``p_blocksize`` fields. Returns a list of human-readable descriptions of
    the applied fixes; an empty list means no repair was possible (or needed) and ``dst``
    is not written. ``src`` is only read, never modified. Never raises.
    """
    try:
        if os.path.getsize(src) > UPX_REPAIR_MAX_BYTES:
            return []
        with open(src, "rb") as fh:
            raw = fh.read(UPX_REPAIR_MAX_BYTES + 1)
        if len(raw) > UPX_REPAIR_MAX_BYTES:
            return []

        data = bytearray(raw)
        offsets = _elf_upx_offsets(data)
        if offsets is None:
            return []
        endian, l_info_off, p_info_off = offsets

        fixes: list[str] = []

        # (a) Magic: restore a custom, non-zero magic used instead of "UPX!" in a plausible count.
        magic_off = l_info_off + 4
        magic = bytes(data[magic_off:magic_off + 4])
        if magic != b"UPX!":
            if magic == b"\x00\x00\x00\x00":
                return []
            count = data.count(magic)
            if not 2 <= count <= 8:
                return []
            data = data.replace(magic, b"UPX!")
            fixes.append(f"restored UPX! magic ({count} occurrences)")

        # (b) Trailing data: the last PackHeader points at p_info_off; UPX data ends 4 bytes later.
        occurrences: list[int] = []
        idx = data.find(b"UPX!", l_info_off + 8)
        while idx != -1:
            occurrences.append(idx)
            idx = data.find(b"UPX!", idx + 1)

        pack_header_off = -1
        for magic_pos in reversed(occurrences):
            for delta in range(0, 64, 4):
                pos = magic_pos + delta
                if pos + 4 > len(data):
                    break
                if struct.unpack_from(endian + "I", data, pos)[0] == p_info_off:
                    pack_header_off = magic_pos
                    data_end = pos + 4
                    if data_end < len(data):
                        fixes.append(f"removed {len(data) - data_end} trailing bytes")
                        del data[data_end:]
                    break
            if pack_header_off != -1:
                break
        if pack_header_off == -1:
            return []

        # (c) Sizes: restore zeroed p_filesize / p_blocksize from the PackHeader's u_file_size.
        if pack_header_off + 28 <= len(data):
            u_file_size = struct.unpack_from(endian + "I", data, pack_header_off + 24)[0]
            if u_file_size > 0:
                restored = False
                for field_off in (p_info_off + 4, p_info_off + 8):
                    if struct.unpack_from(endian + "I", data, field_off)[0] == 0:
                        struct.pack_into(endian + "I", data, field_off, u_file_size)
                        restored = True
                if restored:
                    fixes.append("restored p_filesize/p_blocksize")

        if not fixes:
            return []

        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.chmod(dst, 0o600)
        logger.info("[unpack_native_node] repaired UPX ELF copy at %s: %s", dst, "; ".join(fixes))
        return fixes
    except Exception as exc:  # noqa: BLE001 - the workflow must never crash
        logger.warning("[unpack_native_node] UPX ELF repair failed: %s: %s", type(exc).__name__, exc)
        try:
            if os.path.exists(dst):
                os.remove(dst)
        except OSError:
            pass
        return []
