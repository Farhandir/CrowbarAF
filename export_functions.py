# @category CrowbarAF
"""Ghidra analyzeHeadless -postScript script (PyGhidra / Python 3).

Arguments (in order): <ghidra_input_json_path> <out_json_path>

  ghidra_input.json:
    {"hints":      [{"offset": "0x401000", "rule": "..."}],          # capa addresses
     "findings":   [{"source": "import_combo", "value": "...", ...}], # state.findings
     "combo_apis": {"Process Injection Combo": ["virtualalloc", ...]}}
  out.json: list of dictionaries matching the state.DecompiledFunction schema.

Logic:
  1. For ALL functions in the program, name, address, size, callees and priority are computed
     (no decompile; it is cheap).
  2. Scoring: capa hint +5, dangerous API +4, import combo API +4,
     very large function -2, library/stub = 0 (``is_library_heuristic``: thunk/external,
     ``__libc_``/``_Z``/``std::``/... prefixes, size < 16; is_library=True and priority=0).
     Exception: entry/main and evidence-bearing (capa/IoC) functions are not treated as
     libraries by the name/size heuristic (``SOFT_LIBRARY_REASONS``).
  3. Decompile selection depends on the mode: auto (all if <=300, else 300),
     all (all) or top (MAX_DECOMPILE). If there are no scored functions, a fallback is applied.
  4. Direct callees of decompiled functions are added to the output with ``c_code: ""`` (so the
     call graph connects); the other hundreds of functions do not enter the output.
  5. Address-less IoC -> function mapping: ip/url/domain/registry/file/email values in
     ``findings`` are searched in the program's defined strings (equal or contained in the string);
     the value is added to the ``iocs`` list of the function referencing the matching string, and
     the function gets +3 points (once per function, regardless of the IoC count).
  6. Syscall stubs: for every small non-external function, a tiny libc-style syscall wrapper is
     detected with ``classify_syscall_stub`` (per-ABI number register + ``syscall`` instruction).
     ``FUN_`` names are renamed to the real syscall name (``connect``), the function is marked as a
     library (``syscall_stub``, a soft reason) and the name is written to the record so the host can
     run import-combo matching on static binaries. Uncertain functions are left untouched.

Note: pure logic (scoring/selection) can be imported and tested without Ghidra;
``main()`` runs only in a Ghidra environment (when ``currentProgram`` is present).
"""

import json
import os
from collections import deque

DECOMPILE_TIMEOUT_SECONDS = int(os.environ.get("CROWBAR_DECOMPILE_TIMEOUT", "60"))

CAPA_HIT_BONUS = 5
DANGEROUS_API_BONUS = 4
IMPORT_COMBO_BONUS = 4
LARGE_FUNCTION_BYTES = 10000
LARGE_FUNCTION_PENALTY = 2
IOC_REFERENCE_BONUS = 3  # if the function references an IoC string (once, regardless of the number of IoCs)

# finding types eligible for string->function mapping from findings
IOC_KINDS = ("ip", "url", "domain", "registry", "file", "email")
MIN_IOC_LENGTH = 4  # prevent very short values like "a.b" from matching random strings
MAX_TARGET_IOCS = 2000  # upper bound on searched IoCs (avoid string count x IoC count explosion)
MAX_IOCS_PER_FUNCTION = 20
MAX_DEFINED_DATA = int(os.environ.get("CROWBAR_MAX_DEFINED_DATA", "2000000"))  # Listing fallback cap

MAX_DECOMPILE = int(os.environ.get("CROWBAR_MAX_DECOMPILE", "100"))  # Top-N
FALLBACK_DECOMPILE = int(os.environ.get("CROWBAR_FALLBACK_DECOMPILE", "20"))
DECOMPILE_MODE = os.environ.get("CROWBAR_DECOMPILE_MODE", "top").strip().lower()
AUTO_ALL_CAP = int(os.environ.get("CROWBAR_AUTO_ALL_CAP", "300"))
AUTO_TOP_N = int(os.environ.get("CROWBAR_AUTO_TOP_N", "300"))
MAX_STUBS = 500  # upper bound on callee records without c_code
MAX_SYSCALL_STUB_RECORDS = 500  # upper bound on extra syscall-stub records appended to the output
MAX_AUTHOR_SYMBOLS = 20000  # names hidden from the LLM (functions and globals)
MAX_STRING_REF_FUNCTIONS = 3000  # upper bound on functions scanned for string references
MIN_CONTEXT_FUNCTION_BYTES = 32  # smallest priority-0 function worth a free decompile slot
MAX_CONTEXT_DEPTH_BONUS = 8
MAX_CONTEXT_STRING_REFS = 8
MAX_CONTEXT_CALLEES = 10
MAX_STUB_INSTRUCTIONS = 32
MAX_STUB_BYTES = 256
MAX_STUB_CALLS = 1

# Library/compiler heuristic (is_library_heuristic). Prefix matching is case-sensitive.
LIBRARY_NAME_PREFIXES = (
    "__libc_", "_Z", "std::", "__cxa_", "__gxx_", "j_", "CRT_", "golang.", "runtime.",
)
MIN_FUNCTION_BYTES = 16  # smaller: padding, thunk or a do-nothing RET
# A function considered a library only by the name/size heuristic (without a Ghidra flag);
# if it is entry/main or carries evidence (capa / IoC) it is NOT considered a library: a user
# C++ function starting with "_Z", or a short function referencing an IoC, must not silently drop to 0.
SOFT_LIBRARY_REASONS = frozenset(("prefix", "size", "syscall_stub"))
ENTRY_NAMES = frozenset(("main", "_start", "entry", "wmain"))
MAX_CALLEES = 50
MAX_XREFS = 50

# Lowercase, substring matching (also catches variants such as CreateProcessA/W/Ex)
# Windows: substring match (CreateProcessA/W/Ex variants)
DANGEROUS_APIS_SUBSTRING = (
    "virtualalloc",
    "virtualprotect",
    "createprocess",
    "createremotethread",
    "writeprocessmemory",
    "readprocessmemory",
    "openprocess",
    "ntunmapviewofsection",
    "queueuserapc",
    "setwindowshookex",
    "internetopen",
    "internetconnect",
    "internetreadfile",
    "httpsendrequest",
    "urldownloadtofile",
    "winhttpopen",
    "winexec",
    "shellexecute",
    "cryptencrypt",
    "cryptdecrypt",
    "regsetvalue",
    "regcreatekey",
    "createservice",
)
# Linux: EXACT match ("clone" must not match "deregister_tm_clones")
DANGEROUS_APIS_EXACT = frozenset((
    "socket",
    "connect",
    "bind",
    "listen",
    "accept",
    "sendto",
    "recvfrom",
    "send",
    "recv",
    "execve",
    "execvp",
    "execl",
    "system",
    "popen",
    "fork",
    "clone",
    "dlopen",
    "dlsym",
    "ptrace",
    "mprotect",
    "mmap",
    "munmap",
    "prctl",
    "setuid",
    "setgid",
    "socketpair",
    "sendmsg",
    "recvmsg",
    "execv",
    "execvpe",
    "fexecve",
    "execlp",
    "execle",
    "vfork",
    "mmap64",
    "seteuid",
    "setegid",
    "socketcall",
    "execveat",
    "memfd_create",
))
# Union kept for external imports / backwards compatibility
DANGEROUS_APIS = tuple(DANGEROUS_APIS_SUBSTRING) + tuple(sorted(DANGEROUS_APIS_EXACT))


# --------------------------------------------------------------------------- #
# Pure logic (does not require Ghidra)
# --------------------------------------------------------------------------- #
def base_name(name):
    """'<EXTERNAL>::VirtualAlloc' -> 'virtualalloc'."""
    return str(name).split("::")[-1].strip().lower()


def active_combo_apis(findings, combo_apis):
    """Set of API names contained in the import_combo rules present in findings."""
    apis = set()
    for finding in findings:
        if isinstance(finding, dict) and finding.get("source") == "import_combo":
            for api in combo_apis.get(finding.get("value"), []):
                apis.add(str(api).lower())
    return apis


def collect_target_iocs(findings):
    """Set of IoC values (kind: ip/url/domain/registry/file/email) to search, taken from findings."""
    targets = set()
    for finding in findings:
        if not isinstance(finding, dict) or finding.get("kind") not in IOC_KINDS:
            continue
        value = finding.get("value")
        if isinstance(value, str) and len(value.strip()) >= MIN_IOC_LENGTH:
            targets.add(value.strip())
        if len(targets) >= MAX_TARGET_IOCS:
            break
    return targets


def build_ioc_index(target_iocs):
    """[(lowercase, original), ...] - avoids lowercasing again for every string."""
    return sorted((ioc.lower(), ioc) for ioc in target_iocs)


def match_iocs(text, ioc_index):
    """Matching IoCs (original spelling) if ``text`` equals or contains an IoC.

    Case-insensitive (domain, registry path, URL). The reverse direction (short string inside an IoC)
    is intentionally not searched: short strings produce false positives.
    """
    lowered = str(text).lower()
    if len(lowered.strip()) < MIN_IOC_LENGTH:
        return []
    return [original for low, original in ioc_index if low in lowered]


def add_ioc_hits(hits, entry, iocs):
    """Adds IoCs to ``hits[entry]`` without duplicates (at most MAX_IOCS_PER_FUNCTION per function)."""
    bucket = hits.setdefault(entry, [])
    for ioc in iocs:
        if ioc not in bucket and len(bucket) < MAX_IOCS_PER_FUNCTION:
            bucket.append(ioc)


def _call(obj, method, default):
    """Calls ``obj.method()``; returns ``default`` if missing/failing (Ghidra objects sometimes blow up)."""
    try:
        return getattr(obj, method)()
    except Exception:
        return default


SYSCALL_NUMBER_REGS = {
    "x86-64": frozenset(("eax", "rax")),
    "x86": frozenset(("eax", "rax")),
    "arm": frozenset(("r7",)),
    "arm64": frozenset(("x8", "w8")),
    "mips": frozenset(("v0",)),
}


def _operand_reg(ins, index):
    """Register name of operand ``index`` (lowercase) or None."""
    regs = ins.get("regs")
    if not isinstance(regs, list) or index >= len(regs):
        return None
    reg = regs[index]
    return reg.lower() if isinstance(reg, str) else None


def _operand_scalar(ins, index):
    """Immediate integer value of operand ``index`` or None."""
    scalars = ins.get("scalars")
    if not isinstance(scalars, list) or index >= len(scalars):
        return None
    value = scalars[index]
    return value if isinstance(value, int) and not isinstance(value, bool) else None


def _is_syscall_instruction(abi, ins):
    """True for the architecture's syscall trap instruction (fail-closed)."""
    mnemonic = ins.get("mnemonic")
    if not isinstance(mnemonic, str):
        return False
    mnemonic = mnemonic.lower()
    if abi == "x86-64":
        return mnemonic == "syscall"
    if abi == "x86":
        return mnemonic == "int" and _operand_scalar(ins, 0) == 0x80
    if abi == "arm":
        return mnemonic in ("swi", "svc")
    if abi == "arm64":
        return mnemonic == "svc"
    if abi == "mips":
        return mnemonic == "syscall"
    return False


def _immediate_load(abi, ins):
    """Syscall number if ``ins`` loads an immediate into a register, else None."""
    if abi in ("x86-64", "x86"):
        mnemonic = ins.get("mnemonic")
        if mnemonic == "mov":
            return _operand_scalar(ins, 1)
        if mnemonic == "xor" and _operand_reg(ins, 0) == _operand_reg(ins, 1):
            return 0
        return None
    if abi == "arm":
        if ins.get("mnemonic") in ("mov", "movs", "movw", "mov.w"):
            return _operand_scalar(ins, 1)
        return None
    if abi == "arm64":
        if ins.get("mnemonic") in ("mov", "movz"):
            return _operand_scalar(ins, 1)
        return None
    if abi == "mips":
        mnemonic = ins.get("mnemonic")
        if mnemonic == "li":
            return _operand_scalar(ins, 1)
        if mnemonic in ("addiu", "ori") and _operand_reg(ins, 1) == "zero":
            return _operand_scalar(ins, 2)
    return None


def _resolve_syscall_number(abi, instructions, syscall_index):
    """Resolves the syscall number around ``syscall_index``; None when uncertain.

    The scan goes backwards from the trap. A call between the number-register write and
    the trap may clobber the register, so it aborts the scan (fail-closed).
    """
    if abi == "arm":
        immediate = _operand_scalar(instructions[syscall_index], 0)
        if immediate is not None and 0x900000 <= immediate <= 0x9FFFFF:
            return immediate - 0x900000

    number_regs = SYSCALL_NUMBER_REGS.get(abi, frozenset())
    for index in range(syscall_index - 1, -1, -1):
        ins = instructions[index]
        if not isinstance(ins, dict):
            return None
        if ins.get("is_call"):
            return None
        if _operand_reg(ins, 0) in number_regs:
            return _immediate_load(abi, ins)
    return None


def classify_syscall_stub(abi, instructions, size, tables):
    """Detects a tiny syscall wrapper: ``{"syscall": name, "number": n}`` or None (fail-closed).

    ``instructions`` are plain dicts in program order:
    ``{"mnemonic": str, "regs": [str|None, ...], "scalars": [int|None, ...], "is_call": bool}``.
    """
    try:
        table = tables.get(abi) if isinstance(tables, dict) else None
        if not isinstance(table, dict) or not table:
            return None
        if not isinstance(instructions, list):
            return None
        size = int(size)
        if not 0 < size <= MAX_STUB_BYTES:
            return None
        if len(instructions) > MAX_STUB_INSTRUCTIONS:
            return None

        syscall_indexes = []
        calls = 0
        for index, ins in enumerate(instructions):
            if not isinstance(ins, dict):
                return None
            if ins.get("is_call"):
                calls += 1
            if _is_syscall_instruction(abi, ins):
                syscall_indexes.append(index)
        if len(syscall_indexes) != 1 or calls > MAX_STUB_CALLS:
            return None

        number = _resolve_syscall_number(abi, instructions, syscall_indexes[0])
        if not isinstance(number, int) or isinstance(number, bool):
            return None
        name = table.get(number)
        if not isinstance(name, str) or not name:
            return None
        return {"syscall": name, "number": number}
    except Exception:
        return None


def library_reason(func, size, syscall=None):
    """Why the function is considered a library/stub: ``""`` (not considered) or
    ``"thunk"`` | ``"external"`` | ``"syscall_stub"`` | ``"prefix"`` | ``"size"``
    (first match in that order).
    """
    if _call(func, "isThunk", False):
        return "thunk"
    if _call(func, "isExternal", False):
        return "external"
    if syscall:
        return "syscall_stub"
    name = str(_call(func, "getName", "") or "")
    if name.startswith(LIBRARY_NAME_PREFIXES):
        return "prefix"
    try:
        if int(size) < MIN_FUNCTION_BYTES:
            return "size"
    except (TypeError, ValueError):
        pass
    return ""


def is_entry_name(name):
    """Entry-point/main-like name (always decompiled; never considered a library)."""
    return str(name or "").strip().lower() in ENTRY_NAMES


def is_library_heuristic(func, size):
    """Is this a library/compiler/stub function? (``True`` => is_library, priority 0)

    Returns ``True`` when:
      * Ghidra flag: ``func.isThunk()`` or ``func.isExternal()``;
      * the name starts with one of the ``LIBRARY_NAME_PREFIXES``
        (``__libc_``, ``_Z``, ``std::``, ``__cxa_``, ``__gxx_``, ``j_``, ``CRT_``,
        ``golang.``, ``runtime.``);
      * ``size < 16`` bytes (padding / thunk / do-nothing RET).

    This is a pure heuristic. The exception for evidence-bearing functions is in
    ``collect_records`` (``SOFT_LIBRARY_REASONS``).
    """
    return bool(library_reason(func, size))


def compute_priority(capa_hits, callee_names, size, is_library, combo_apis, ioc_hits=None):
    """Function priority score (libraries/thunks are always 0).

    ``ioc_hits``: IoCs the function uses via string references; if non-empty, +3 (once).
    """
    if is_library:
        return 0

    priority = 0
    if capa_hits:
        priority += CAPA_HIT_BONUS
    if ioc_hits:
        priority += IOC_REFERENCE_BONUS

    names = [base_name(n) for n in callee_names]
    substring_hit = any(api in name for name in names for api in DANGEROUS_APIS_SUBSTRING)
    exact_hit = any(name in DANGEROUS_APIS_EXACT for name in names)
    if substring_hit or exact_hit:
        priority += DANGEROUS_API_BONUS
    if combo_apis and any(name in combo_apis for name in names):
        priority += IMPORT_COMBO_BONUS

    if size > LARGE_FUNCTION_BYTES:
        priority -= LARGE_FUNCTION_PENALTY
    return max(priority, 0)


def propagate_priority(records, hops=2):
    """Raise callees of high-priority functions (a wrapper may hide the payload)."""
    by_offset = {r["offset"]: r for r in records}
    for _ in range(max(1, hops)):
        changed = False
        for r in records:
            if (r.get("priority") or 0) <= 0:
                continue
            for callee in r.get("callees") or []:
                target = by_offset.get(callee)
                if target is None or target.get("is_library"):
                    continue
                new = max(target.get("priority") or 0, (r.get("priority") or 0) - 1)
                if new > (target.get("priority") or 0):
                    target["priority"] = new
                    changed = True
        if not changed:
            break


def effective_decompile_limit(total: int) -> int:
    """Auto: all if <=AUTO_ALL_CAP, else AUTO_TOP_N; all: all; top: MAX_DECOMPILE."""
    if DECOMPILE_MODE == "all":
        return max(1, total)
    if DECOMPILE_MODE == "auto":
        return max(1, total if total <= AUTO_ALL_CAP else AUTO_TOP_N)
    return max(1, MAX_DECOMPILE)


def context_score(record, depth):
    """Usefulness of an otherwise unscored function for a free decompile slot.

    String references and call-graph fan-out make a function interesting; a small
    distance from an entry point adds context. ``depth=None`` means unreachable and
    therefore adds no depth bonus.
    """
    string_refs = record.get("string_refs", 0) or 0
    try:
        string_refs = int(string_refs)
    except (TypeError, ValueError):
        string_refs = 0
    callees = record.get("callees") or []
    score = 2 * min(string_refs, MAX_CONTEXT_STRING_REFS) + min(len(callees), MAX_CONTEXT_CALLEES)
    if depth is not None:
        score += max(0, MAX_CONTEXT_DEPTH_BONUS - 2 * int(depth))
    return score


def entry_depths(records):
    """BFS depth from entry/main functions over ``callees``: ``{offset: depth}``.

    Iterative and cycle-safe: each record is visited once. Callees that are not part
    of ``records`` (imports/externals) are ignored.
    """
    by_offset = {r["offset"]: r for r in records}
    depths = {}
    queue = deque()
    for record in records:
        if record.get("is_entry") or is_entry_name(record.get("name")):
            if record["offset"] not in depths:
                depths[record["offset"]] = 0
                queue.append(record["offset"])
    while queue:
        offset = queue.popleft()
        depth = depths[offset]
        for callee in by_offset[offset].get("callees") or []:
            if callee in depths or callee not in by_offset:
                continue
            depths[callee] = depth + 1
            queue.append(callee)
    return depths


def plan_export(records):
    """Selects (functions to decompile, callee records without c_code) from the record list.

    * mode=auto: all if <=300 functions; otherwise the first 300.
    * mode=all: all functions; mode=top: the first MAX_DECOMPILE.
    * If there are no scored functions: the largest non-library FALLBACK_DECOMPILE functions
      in top mode; auto/all use the context ranking instead.
    * Outside top mode, free slots are filled with useful priority-0 functions (32 bytes up
      to LARGE_FUNCTION_BYTES), ranked by ``context_score``.
    * Direct (internal) callees of the selected functions are added as stubs (at most MAX_STUBS).
    """
    limit = effective_decompile_limit(len(records))
    # Library/stub records always have priority 0: keep them out of Top-N so they do not get
    # decompiled for nothing and waste the LLM token budget (also guaranteed after propagate_priority).
    for r in records:
        if r.get("is_library"):
            r["priority"] = 0

    ranked = sorted(records, key=lambda r: (-r["priority"], r["size"], r["offset"]))
    chosen = []
    seen = set()

    def add(r):
        if r["offset"] not in seen and len(chosen) < limit:
            chosen.append(r)
            seen.add(r["offset"])

    # Entry point / main is always analyzed; compiler stubs must not crowd it out.
    for r in records:
        if r.get("is_entry") or is_entry_name(r.get("name")):
            add(r)

    scored = [r for r in ranked if r["priority"] > 0]
    if scored:
        for r in scored:
            add(r)
    elif DECOMPILE_MODE == "top":
        pool = [r for r in records if not r["is_library"] and 0 < r["size"] <= LARGE_FUNCTION_BYTES]
        pool.sort(key=lambda r: (-r["size"], r["offset"]))
        fallback_limit = min(FALLBACK_DECOMPILE, limit)
        for r in pool[:min(len(pool), fallback_limit)]:
            add(r)

    # Never displace a scored/entry function: only fill slots that are still free. The same
    # ranking is used in auto/all when nothing scored at all (no top-mode fallback there).
    if DECOMPILE_MODE != "top" and len(chosen) < limit:
        depths = entry_depths(records)
        pool = [
            r for r in records
            if not r.get("is_library")
            and MIN_CONTEXT_FUNCTION_BYTES <= r["size"] <= LARGE_FUNCTION_BYTES
            and r["offset"] not in seen
        ]
        pool.sort(key=lambda r: (
            -context_score(r, depths.get(r["offset"])), -r["size"], r["offset"]))
        for r in pool:
            add(r)
            if len(chosen) >= limit:
                break

    by_offset = {r["offset"]: r for r in records}
    seen = set(r["offset"] for r in chosen)
    stubs = []
    for record in chosen:
        for callee in record["callees"]:
            if callee in seen:
                continue
            target = by_offset.get(callee)
            if target is None:  # external (import) function
                continue
            seen.add(callee)
            stubs.append(target)
            if len(stubs) >= MAX_STUBS:
                return chosen, stubs
    return chosen, stubs


def write_results(path, results):
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=True)


def read_input(path):
    """Returns (hints, findings, combo_apis, decoded_hints); on error: empty values."""
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except Exception as exc:
        printerr("[export_functions] failed to read input: " + str(exc))  # noqa: F821 (Ghidra)
        return [], [], {}, []
    if not isinstance(data, dict):
        return [], [], {}, []

    hints = data.get("hints")
    findings = data.get("findings")
    combo_apis = data.get("combo_apis")
    decoded_hints = data.get("decoded_hints")
    return (
        hints if isinstance(hints, list) else [],
        findings if isinstance(findings, list) else [],
        combo_apis if isinstance(combo_apis, dict) else {},
        decoded_hints if isinstance(decoded_hints, list) else [],
    )


def read_syscall_tables(path):
    """Reads ``syscall_tables`` from the input JSON, with integer syscall numbers.

    JSON object keys are strings; they are converted back to ``int``. Malformed or
    missing data yields ``{}`` and this function never raises.
    """
    try:
        with open(path, "r", encoding="utf-8") as fh:
            data = json.load(fh)
        raw = data.get("syscall_tables") if isinstance(data, dict) else None
        if not isinstance(raw, dict):
            return {}
        tables = {}
        for abi, table in raw.items():
            if not isinstance(abi, str) or not isinstance(table, dict):
                continue
            converted = {}
            for number, name in table.items():
                try:
                    key = int(number)
                except (TypeError, ValueError):
                    continue
                if isinstance(name, str) and name:
                    converted[key] = name
            if converted:
                tables[abi] = converted
        return tables
    except Exception:
        return {}


# --------------------------------------------------------------------------- #
# Part tied to the Ghidra API
# --------------------------------------------------------------------------- #
def fmt_addr(addr):
    """Converts a Ghidra address to the '0x401000' form (consistent with the hint format)."""
    return "0x%x" % (int(addr.getOffset()) & 0xFFFFFFFFFFFFFFFF)


def _register_name(register):
    """Register name (lowercase) from a Ghidra Register-like object, or None."""
    if register is None:
        return None
    try:
        name = register.getName()
    except Exception:
        name = str(register)
    return str(name).lower()


def ghidra_abi():
    """ABI key for ``SYSCALL_TABLES`` from the loaded ELF program, or None (never raises).

    Only ELF is considered: PE/Mach-O and unknown processors (MIPS64, PowerPC, ...) return None.
    """
    try:
        executable_format = str(currentProgram.getExecutableFormat() or "")  # noqa: F821
        if "ELF" not in executable_format.upper():
            return None
        language = currentProgram.getLanguage()  # noqa: F821
        processor = str(language.getProcessor().toString()).strip().lower()
        size = int(language.getLanguageDescription().getSize())
        if processor == "x86":
            if size == 64:
                return "x86-64"
            if size == 32:
                return "x86"
        elif processor == "arm":
            if size == 32:
                return "arm"
        elif processor == "aarch64":
            return "arm64"
        elif processor == "mips":
            if size == 32:
                return "mips"
        return None
    except Exception:
        return None


def instruction_dicts(func):
    """Instruction dicts (program order) for ``classify_syscall_stub`` (at most MAX+1)."""
    instructions = []
    try:
        listing = currentProgram.getListing()  # noqa: F821
        for ins in listing.getInstructions(func.getBody(), True):
            try:
                regs = []
                scalars = []
                for index in range(int(ins.getNumOperands())):
                    regs.append(_register_name(ins.getRegister(index)))
                    scalar = ins.getScalar(index)
                    scalars.append(scalar.getValue() if scalar is not None else None)
                instructions.append({
                    "mnemonic": str(ins.getMnemonicString() or "").lower(),
                    "regs": regs,
                    "scalars": scalars,
                    "is_call": bool(ins.getFlowType().isCall()),
                })
            except Exception:
                return instructions
            if len(instructions) >= MAX_STUB_INSTRUCTIONS + 1:
                break
    except Exception:
        return instructions
    return instructions


def detect_syscall_stubs(abi, tables):
    """Renames detected syscall wrappers and returns ``{entry_offset: syscall_name}``.

    Only ``FUN_`` functions are renamed (existing real names are kept but still reported).
    Every uncertainty leaves the function exactly as it is.
    """
    hits = {}
    if not abi or not isinstance(tables, dict) or not tables:
        return hits
    try:
        from ghidra.program.model.symbol import SourceType
    except Exception:
        return hits
    try:
        for func in currentProgram.getFunctionManager().getFunctions(True):  # noqa: F821
            try:
                if func.isExternal():
                    continue
                size = int(func.getBody().getNumAddresses())
                if size > MAX_STUB_BYTES:
                    continue
                result = classify_syscall_stub(abi, instruction_dicts(func), size, tables)
                if not result:
                    continue
                name = result["syscall"]
                entry = fmt_addr(func.getEntryPoint())
                old_name = str(func.getName())
                if old_name.startswith("FUN_"):
                    try:
                        func.setName(name, SourceType.ANALYSIS)
                    except Exception:
                        try:
                            func.setName(name + "_" + entry[2:], SourceType.ANALYSIS)
                        except Exception:
                            pass
                hits[entry] = name
            except Exception as exc:
                printerr("[export_functions] failed to detect syscall stub: " + str(exc))  # noqa: F821
    except Exception as exc:
        printerr("[export_functions] syscall stub detection failed: " + str(exc))  # noqa: F821
    return hits


def map_hints_to_functions(hints):
    """Finds functions containing hint addresses: {entry_str: [rule, ...]}."""
    hits = {}
    for hint in hints:
        try:
            func = None
            for addr in _ghidra_candidates(int(str(hint["offset"]), 16)):
                func = getFunctionContaining(addr)  # noqa: F821 (Ghidra)
                if func is not None:
                    break
            if func is None:
                continue
            entry = fmt_addr(func.getEntryPoint())
            rule = str(hint.get("rule", ""))
            rules = hits.setdefault(entry, [])
            if rule and rule not in rules:
                rules.append(rule)
        except Exception as exc:
            printerr("[export_functions] failed to process hint: " + str(exc))  # noqa: F821
    return hits


def _iter_defined_data():
    """Defined strings/data: DefinedDataIterator if available, else Listing.getDefinedData.

    Ghidra 12.1.4 does not expose ``DefinedDataIterator.definedStrings``; the
    Listing fallback is the real path. The iterator branch keeps the fake-Ghidra
    unit tests and older versions working.
    """
    try:
        from ghidra.program.util import DefinedDataIterator

        if hasattr(DefinedDataIterator, "definedStrings"):
            yield from DefinedDataIterator.definedStrings(currentProgram)  # noqa: F821
            return
    except Exception:
        pass
    listing = currentProgram.getListing()  # noqa: F821
    for i, data in enumerate(listing.getDefinedData(True)):  # noqa: F821
        if i >= MAX_DEFINED_DATA:
            break
        yield data


def _function_for_ref(ref, ref_manager, func_manager, depth=0):
    """Resolve a reference to a containing function; follow data pointer chains."""
    try:
        source = ref.getFromAddress()
    except Exception:
        return None
    if source is None or not source.isMemoryAddress():
        return None
    func = func_manager.getFunctionContaining(source)
    if func is not None:
        return func
    if depth >= 3:
        return None
    try:
        for ref2 in ref_manager.getReferencesTo(source):
            func = _function_for_ref(ref2, ref_manager, func_manager, depth + 1)
            if func is not None:
                return func
    except Exception:
        return None
    return None


def map_iocs_to_functions(target_iocs):
    """Searches for IoCs in the program's defined strings; maps them to referencing functions.

    Returns: {function_entry_address: [ioc, ...]}. The function containing the source
    address of the reference to the string is found; if there is no direct code reference, the data/pointer
    chain is followed up to 3 hops (the global ``const char *u`` case). On error, whatever was
    found so far is returned.
    """
    hits = {}
    if not target_iocs:
        return hits
    seen = matched_data = refs_seen = 0
    try:
        ioc_index = build_ioc_index(target_iocs)
        ref_manager = currentProgram.getReferenceManager()  # noqa: F821 (Ghidra)
        func_manager = currentProgram.getFunctionManager()  # noqa: F821 (Ghidra)
        for data in _iter_defined_data():
            seen += 1
            try:
                value = data.getValue()
                text = str(value) if value is not None else str(data.getDefaultValueRepresentation())
                matched = match_iocs(text, ioc_index)
                if not matched:
                    continue
                matched_data += 1
                # The IoC may start at an offset inside the defined string (Ghidra
                # sometimes keeps a leading length/format byte, e.g. "?http://...").
                addrs = [data.getAddress()]
                low = str(text).lower()
                for ioc in matched:
                    pos = low.find(str(ioc).lower())
                    if pos > 0:
                        try:
                            addrs.append(data.getAddress().add(pos))
                        except Exception:
                            pass
                for addr in addrs:
                    for ref in ref_manager.getReferencesTo(addr):
                        refs_seen += 1
                        func = _function_for_ref(ref, ref_manager, func_manager)
                        if func is None:
                            continue
                        add_ioc_hits(hits, fmt_addr(func.getEntryPoint()), matched)
            except Exception as exc:
                printerr("[export_functions] failed to process string: " + str(exc))  # noqa: F821
    except Exception as exc:
        printerr("[export_functions] IoC mapping failed: " + str(exc))  # noqa: F821
    if os.environ.get("CROWBAR_IOC_DEBUG"):
        printerr(f"[export_functions] ioc debug: seen={seen} matched_data={matched_data} "  # noqa: F821
                 f"refs={refs_seen} hits={len(hits)}")
    return hits


def _is_string_data(data):
    """Heuristic for a defined string (tolerant of minimal fake Ghidra objects)."""
    try:
        value = data.getValue()
    except Exception:
        value = None
    if isinstance(value, str):
        return True
    try:
        type_name = str(data.getDataType().getName()).lower()
    except Exception:
        type_name = ""
    if "string" in type_name or "unicode" in type_name:
        return True
    # Unknown object/value (old API surface or a test fake): keep it rather than undercount.
    return value is None


def count_string_refs(func, cap=8):
    """Number of distinct defined strings referenced from the function body (at most ``cap``).

    Uses the reference manager and listing like ``map_iocs_to_functions``. Any error
    (broken Ghidra object, unsupported API) yields 0 so it can never abort the export.
    """
    try:
        cap = int(cap)
        if cap <= 0:
            return 0
        ref_manager = currentProgram.getReferenceManager()  # noqa: F821 (Ghidra)
        body = func.getBody()
        try:
            listing = currentProgram.getListing()  # noqa: F821 (Ghidra)
            instructions = list(listing.getInstructions(body, True))
        except Exception:
            instructions = None

        seen = set()
        count = 0
        if instructions:
            for ins in instructions:
                for ref in ref_manager.getReferencesFrom(ins.getAddress()):
                    target = ref.getToAddress()
                    if target is None or not target.isMemoryAddress():
                        continue
                    offset = target.getOffset()
                    if offset in seen:
                        continue
                    data = listing.getDefinedDataAt(target)
                    if data is None or not _is_string_data(data):
                        continue
                    seen.add(offset)
                    count += 1
                    if count >= cap:
                        return count
            return count

        # Fallback for API surfaces without instruction iteration (fakes / older Ghidra):
        # scan defined strings and keep those referenced from inside this function.
        for data in _iter_defined_data():
            if not _is_string_data(data):
                continue
            addr = data.getAddress()
            offset = addr.getOffset()
            if offset in seen:
                continue
            for ref in ref_manager.getReferencesTo(addr):
                source = ref.getFromAddress()
                if source is None or not source.isMemoryAddress():
                    continue
                try:
                    in_body = bool(body.contains(source))
                except Exception:
                    try:
                        in_body = bool(func.contains(source.getOffset()))
                    except Exception:
                        in_body = True
                if not in_body:
                    continue
                seen.add(offset)
                count += 1
                break
            if count >= cap:
                return count
        return count
    except Exception:
        return 0


VIVISECT_PIE_BASE = 0x2000000  # capa/FLOSS (PyVivisect) load base for PIE samples


def _to_address(n):
    """int -> Ghidra Address. Passed as a hex string: a Python int above 0x7fffffff makes JPype
    pick toAddr(int) and overflow, which dropped every hint of 64-bit PE files."""
    return toAddr("0x%x" % n)  # noqa: F821


def _ghidra_candidates(raw):
    """Address candidates: raw, and (for PIE) capa/FLOSS base 0x2000000 -> Ghidra image base."""
    if raw is None:
        return []
    try:
        n = int(raw, 16) if isinstance(raw, str) and raw.lower().startswith("0x") else int(raw)
    except Exception:
        return []
    out = []
    try:
        a = _to_address(n)
        if a is not None:
            out.append(a)
    except Exception:
        pass
    if n >= VIVISECT_PIE_BASE:
        try:
            base = currentProgram.getImageBase().getOffset()  # noqa: F821
            a = _to_address(n - VIVISECT_PIE_BASE + base)
            if a is not None:
                out.append(a)
        except Exception:
            pass
    return out


def map_decoded_hints_to_functions(decoded_hints):
    """Binds FLOSS decoded/tight/stack metadata to functions.

    Finds the function containing the ``function`` / ``decoded_at`` / ``program_counter``
    addresses; if it is a decoder helper, also adds its direct callers (1 hop).
    If ``address`` is given, string references are followed as well.
    """
    hits = {}
    if not decoded_hints:
        return hits
    try:
        from ghidra.util.task import TaskMonitor  # noqa: F401

        ref_manager = currentProgram.getReferenceManager()  # noqa: F821
        func_manager = currentProgram.getFunctionManager()  # noqa: F821
        for hint in decoded_hints:
            if not isinstance(hint, dict):
                continue
            value = str(hint.get("value", "")).strip()
            if not value:
                continue
            funcs = []
            for key in ("function", "decoded_at", "program_counter"):
                for addr in _ghidra_candidates(hint.get(key)):
                    func = func_manager.getFunctionContaining(addr)
                    if func is not None:
                        funcs.append(func)
            for addr in _ghidra_candidates(hint.get("address")):
                for ref in ref_manager.getReferencesTo(addr):
                    f = _function_for_ref(ref, ref_manager, func_manager)
                    if f is not None:
                        funcs.append(f)
            for func in list(funcs):
                try:
                    for caller in func.getCallingFunctions(TaskMonitor.DUMMY):
                        funcs.append(caller)
                except Exception:
                    pass
            for func in funcs:
                add_ioc_hits(hits, fmt_addr(func.getEntryPoint()), [value])
    except Exception as exc:
        printerr("[export_functions] decoded hint mapping failed: " + str(exc))  # noqa: F821
    return hits


def get_callees(func):
    """Called functions: (hex addresses, names). Only addresses are written to JSON."""
    from ghidra.util.task import TaskMonitor

    addrs = []
    names = []
    try:
        for callee in func.getCalledFunctions(TaskMonitor.DUMMY):
            addr = fmt_addr(callee.getEntryPoint())
            if addr in addrs:
                continue
            addrs.append(addr)
            names.append(str(callee.getName()))
            if len(addrs) >= MAX_CALLEES:
                break
    except Exception as exc:
        printerr("[export_functions] failed to get callees: " + str(exc))  # noqa: F821
    return addrs, names


def get_xrefs(func):
    """Source addresses of references to the function ('0x...'; unique, at most MAX_XREFS)."""
    xrefs = []
    try:
        ref_manager = currentProgram.getReferenceManager()  # noqa: F821 (Ghidra)
        for ref in ref_manager.getReferencesTo(func.getEntryPoint()):
            source = ref.getFromAddress()
            if not source.isMemoryAddress():
                continue
            text = fmt_addr(source)
            if text not in xrefs:
                xrefs.append(text)
            if len(xrefs) >= MAX_XREFS:
                break
    except Exception as exc:
        printerr("[export_functions] failed to get xrefs: " + str(exc))  # noqa: F821
    return xrefs


def decompile(decomp, func):
    """Returns (c_code, warnings). Decompiler error messages, if non-empty, are added to warnings."""
    warnings = []
    try:
        res = decomp.decompileFunction(func, DECOMPILE_TIMEOUT_SECONDS, monitor)  # noqa: F821
    except Exception as exc:
        return "", ["decompile exception: " + str(exc)]
    if res is None:
        return "", ["decompiler returned no result"]

    message = res.getErrorMessage()
    if message is not None and str(message).strip():
        warnings.append(str(message).strip())
    if res.isTimedOut():
        warnings.append("decompile timeout")

    if not res.decompileCompleted():
        return "", warnings or ["decompile did not complete"]
    decompiled = res.getDecompiledFunction()
    code = str(decompiled.getC()) if decompiled is not None else ""
    return code, warnings


def collect_records(hits, combo_apis, ioc_hits=None, syscall_stubs=None):
    """Produces a decompile-free record (name, address, size, callees, priority) for ALL functions.

    ``ioc_hits``: {entry_address: [ioc, ...]} (output of ``map_iocs_to_functions``).
    ``syscall_stubs``: {entry_address: syscall_name} (output of ``detect_syscall_stubs``).
    """
    ioc_hits = ioc_hits or {}
    syscall_stubs = syscall_stubs or {}
    records = []
    try:
        entry_point = currentProgram.getEntryPoint()  # noqa: F821 (Ghidra)
    except Exception:
        entry_point = None
    for func in currentProgram.getFunctionManager().getFunctions(True):  # noqa: F821 (Ghidra)
        try:
            if func.isExternal():
                continue

            entry = fmt_addr(func.getEntryPoint())
            capa_hits = list(hits.get(entry, []))
            iocs = list(ioc_hits.get(entry, []))
            syscall = str(syscall_stubs.get(entry, "") or "")
            size = int(func.getBody().getNumAddresses())
            callee_addrs, callee_names = get_callees(func)
            try:
                is_entry = bool(entry_point is not None and func.getEntryPoint() == entry_point)
            except Exception:
                is_entry = False

            reason = library_reason(func, size, syscall)
            is_library = bool(reason)
            # Evidence/entry exception: the name/size heuristic alone does not make an entry/main
            # function or one carrying evidence a library (the Ghidra thunk/external flag is still definitive).
            if reason in SOFT_LIBRARY_REASONS and (
                    is_entry or is_entry_name(func.getName()) or capa_hits or iocs):
                is_library = False

            records.append({
                "offset": entry,
                "name": str(func.getName()),
                "priority": compute_priority(capa_hits, callee_names, size, is_library, combo_apis, iocs),
                "size": size,
                "is_library": is_library,
                "callees": callee_addrs,
                "xrefs": [],
                "decompile_warnings": [],
                "capa_hits": capa_hits,
                "iocs": iocs,
                "is_entry": is_entry,
                "c_code": "",
                "llm_summary": "",
                "syscall": syscall,
                "_func": func,
            })
        except Exception as exc:
            printerr("[export_functions] failed to score function: " + str(exc))  # noqa: F821
    return records


def fill_string_refs(records):
    """Counts string references for priority-0 candidates when free decompile slots exist.

    Top mode never fills free slots, so it skips the (Ghidra-side, potentially expensive)
    scan entirely. At most ``MAX_STRING_REF_FUNCTIONS`` records are inspected.
    """
    if DECOMPILE_MODE == "top":
        return
    limit = effective_decompile_limit(len(records))
    preselected = sum(
        1 for record in records
        if (record.get("priority") or 0) > 0
        or record.get("is_entry")
        or is_entry_name(record.get("name"))
    )
    if preselected >= limit:
        return
    candidates = [
        record for record in records
        if not record.get("is_library") and (record.get("priority") or 0) == 0
    ]
    for record in candidates[:MAX_STRING_REF_FUNCTIONS]:
        record["string_refs"] = count_string_refs(record["_func"])


def author_symbols(records):
    """Names the sample author chose: ``{name: "FUN_<addr>" | "DAT_<addr>"}`` (functions and globals).

    Imported API names are excluded. Used to hide names from the LLM; any error gives a partial map.
    """
    out = {}
    try:
        currentProgram  # noqa: B018, F821 (injected by Ghidra, not always a module global)
    except NameError:
        return out  # outside Ghidra (unit tests)
    try:
        table = currentProgram.getSymbolTable()  # noqa: F821 (Ghidra)
        external = set(str(s.getName()) for s in table.getExternalSymbols())
        for symbol in table.getDefinedSymbols():
            if len(out) >= MAX_AUTHOR_SYMBOLS:
                break
            name = str(symbol.getName())
            address = symbol.getAddress()
            if (name in external or symbol.isExternal() or not address.isMemoryAddress()
                    or str(symbol.getSource()) not in ("IMPORTED", "USER_DEFINED")
                    or str(symbol.getSymbolType()) != "Label"):
                continue
            out[name] = "DAT_%08x" % address.getOffset()
        for record in records:
            name = str(record.get("name") or "")
            # Names Ghidra recognized itself (function ID, syscall stubs) are evidence, not claims.
            source = str(record["_func"].getSymbol().getSource())
            if (source in ("IMPORTED", "USER_DEFINED") and not record.get("is_library")
                    and name not in external and len(out) < MAX_AUTHOR_SYMBOLS):
                out[name] = "FUN_%08x" % int(str(record["offset"]), 16)
    except Exception as exc:
        printerr("[export_functions] failed to collect author symbols: " + str(exc))  # noqa: F821
    return out


def write_program_functions_meta(out_json_path, records):
    """Writes ``<out_json_path>.meta.json`` with the real (non-library) function count.

    Never raises: a metadata failure must not fail the export itself.
    """
    try:
        count = sum(1 for record in records if not record.get("is_library"))
        meta = {"program_functions": count}
        symbols = author_symbols(records)
        if symbols:
            meta["author_symbols"] = symbols
        with open(out_json_path + ".meta.json", "w", encoding="utf-8") as fh:
            json.dump(meta, fh, ensure_ascii=True)
    except Exception as exc:
        printerr("[export_functions] failed to write meta file: " + str(exc))  # noqa: F821


def main():
    from ghidra.app.decompiler import DecompInterface

    args = getScriptArgs()  # noqa: F821 (Ghidra)
    if len(args) < 2:
        printerr("Usage: export_functions.py <ghidra_input_json_path> <out_json_path>")  # noqa: F821
        return
    input_json_path, out_json_path = args[0], args[1]

    results = []
    try:
        hints, findings, combo_apis, decoded_hints = read_input(input_json_path)
        syscall_tables = read_syscall_tables(input_json_path)
        abi = ghidra_abi()
        syscall_stubs = {}
        if abi and syscall_tables:
            syscall_stubs = detect_syscall_stubs(abi, syscall_tables)
            println("[export_functions] detected %d syscall stubs (%s)" % (len(syscall_stubs), abi))  # noqa: F821

        hits = map_hints_to_functions(hints)
        combo_set = active_combo_apis(findings, combo_apis)

        ioc_hits = map_iocs_to_functions(collect_target_iocs(findings))
        decoded_hits = map_decoded_hints_to_functions(decoded_hints)
        for entry, values in decoded_hits.items():
            add_ioc_hits(ioc_hits, entry, values)
        println("[export_functions] %d functions reference an IoC/decoded string" % len(ioc_hits))  # noqa: F821

        records = collect_records(hits, combo_set, ioc_hits, syscall_stubs)
        propagate_priority(records)
        write_program_functions_meta(out_json_path, records)
        fill_string_refs(records)
        chosen, stubs = plan_export(records)
        println("[export_functions] scanned %d functions (%d library/stub), %d to decompile, %d stubs" % (  # noqa: F821
            len(records), sum(1 for r in records if r["is_library"]), len(chosen), len(stubs)))

        decomp = DecompInterface()
        decomp.openProgram(currentProgram)  # noqa: F821
        try:
            for record in chosen:
                record["c_code"], record["decompile_warnings"] = decompile(decomp, record["_func"])
        finally:
            decomp.dispose()

        for record in chosen + stubs:
            record["xrefs"] = get_xrefs(record["_func"])
            del record["_func"]
            record.pop("is_entry", None)
            record.pop("string_refs", None)
            results.append(record)

        # All detected syscall names must reach the host (import-combo matching on static binaries),
        # even when their wrapper was not selected for decompilation.
        output_offsets = {record["offset"] for record in results}
        extra = 0
        for record in records:
            if extra >= MAX_SYSCALL_STUB_RECORDS:
                break
            if not record.get("syscall") or record["offset"] in output_offsets:
                continue
            record["c_code"] = ""
            record["xrefs"] = get_xrefs(record["_func"])
            del record["_func"]
            record.pop("is_entry", None)
            record.pop("string_refs", None)
            results.append(record)
            output_offsets.add(record["offset"])
            extra += 1
    except Exception as exc:
        printerr("[export_functions] unexpected error: " + str(exc))  # noqa: F821

    # Always write the output file, even on error (even if empty)
    write_results(out_json_path, results)
    println("[export_functions] wrote %d records: %s" % (len(results), out_json_path))  # noqa: F821


try:
    currentProgram  # noqa: B018, F821 (injected by Ghidra)
except NameError:
    pass  # imported outside Ghidra (tests): do not run main()
else:
    main()
