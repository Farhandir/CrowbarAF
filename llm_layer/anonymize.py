"""Hide author-chosen names from the LLM.

Function, global and local names are chosen by the sample author and steer the model: a
destructive function called ``backup_files`` looks harmless, harmless code called
``steal_credentials`` looks malicious. Names are replaced by addresses (``FUN_00401000``).
Imported API, libc and syscall names stay: they are behavior, not claims.

Not covered (names stay): .NET members and Go/C++ qualified names, which are not single C tokens.
"""
from __future__ import annotations

import logging
import re
from dataclasses import replace

from syscall_tables import SYSCALL_TABLES

from .types import FunctionInfo

logger = logging.getLogger(__name__)

_TOKEN_RE = re.compile(r"(?<!\w)[A-Za-z_]\w*", re.ASCII)  # not the "x20" of 0x20
# One local declaration ("char *name [32];"); statements such as "return x;" are not declarations.
_DECLARATION_RE = re.compile(r"(?!(?:return|goto|break|continue|do|else)\b)[A-Za-z_][\w\s*]*[\s*]\w+\s*(?:\[[^\]]*\]\s*)*;")
# String/char literals are copied unchanged. Comments are matched too (an apostrophe in one must not
# start a literal) but rewritten: Ghidra prints symbol names in them.
_OPAQUE_RE = re.compile(r'"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|/\*.*?\*/|//[^\n]*', re.DOTALL)
_GENERIC_FUNCTION_RE = re.compile(r"^(?:thunk_)?(?:FUN|SUB|LAB|DAT|PTR)_|^(?:entry|main|_?start|WinMain|wWinMain|DllMain)$")
_GENERIC_LOCAL_RE = re.compile(
    r"^(?:local_|param_|in_|unaff_|extraout_|[a-z]{1,3}Stack|[a-z]{1,4}Var\d+$)")
_ARRAY_SUFFIX_RE = re.compile(r"\s*(?:\[[^\]]*\]\s*)+$")
_KEYWORDS = frozenset("auto break case char const continue default do double else enum extern float for goto if int "
                      "long register return short signed sizeof static struct switch typedef union unsigned void "
                      "volatile while code bool true false".split())
# Standard names kept even in statically linked binaries, where libc is ordinary code.
_STANDARD_NAMES = frozenset("""
abort abs accept access atoi atol bind bsearch calloc chdir chmod chown close closedir connect dlopen dlsym dup dup2
execl execle execlp execv execve execvp exit fclose fcntl fdopen feof fflush fgetc fgets fopen fork fprintf fputc fputs
fread free freeaddrinfo fseek ftell fwrite getaddrinfo getc getenv gethostbyname getopt getpid getpwnam getpwuid htonl
htons inet_addr inet_aton inet_ntoa inet_ntop inet_pton ioctl isalnum isalpha isdigit isspace kill listen lseek malloc
memchr memcmp memcpy memmove memset mkdir mmap mprotect munmap ntohl ntohs open opendir pclose perror pipe poll popen
printf pthread_create ptrace putc putchar puts qsort rand random read readdir readlink realloc recv recvfrom rename
rewind rmdir select send sendto setenv setsid setsockopt sigaction signal sleep snprintf socket sprintf srand srandom
sscanf stat strcasecmp strcat strchr strcmp strcpy strdup strerror strlen strncasecmp strncat strncmp strncpy strrchr
strstr strtok strtol strtoul syslog system time tolower toupper umask uname unlink usleep vfprintf vprintf vsnprintf
vsprintf wait waitpid write environ errno optarg opterr optind stderr stdin stdout wcscat wcscmp wcscpy wcslen wcsncmp wcsncpy wcsstr
""".split()) | frozenset(str(name) for table in SYSCALL_TABLES.values() for name in table.values())


def is_author_name(name: str) -> bool:
    """A plain identifier chosen by the author (not generic, standard or compiler-reserved)."""
    return bool(_TOKEN_RE.fullmatch(name or "") and not name.startswith("_")
                and name not in _STANDARD_NAMES and name not in _KEYWORDS
                and not _GENERIC_FUNCTION_RE.search(name))


def _split_member(value: str) -> tuple[str, str]:
    """``a.dll!0x1000`` -> (``a.dll``, ``0x1000``); the main file has an empty member."""
    member, sep, rest = (value or "").rpartition("!")
    return (member, rest) if sep else ("", value or "")


def _rewrite(code: str, mapping: dict[str, str]) -> str:
    def swap(match: re.Match) -> str:
        before = match.string[:match.start()].rstrip()
        if before.endswith((".", "->")):  # struct field, not an identifier of its own
            return match.group()
        return mapping.get(match.group(), match.group())

    out, pos = [], 0
    for opaque in _OPAQUE_RE.finditer(code):
        text = opaque.group()
        out += [_TOKEN_RE.sub(swap, code[pos:opaque.start()]),
                _TOKEN_RE.sub(swap, text) if text.startswith("/") else text]
        pos = opaque.end()
    return "".join(out) + _TOKEN_RE.sub(swap, code[pos:])


def _declared(part: str) -> str | None:
    """Declared name in ``type name`` (a lone token is a type, not a name)."""
    tokens = _TOKEN_RE.findall(_ARRAY_SUFFIX_RE.sub("", part.split("=", 1)[0]))
    return tokens[-1] if len(tokens) >= 2 and tokens[-1] not in _KEYWORDS else None


def _local_names(code: str) -> dict[str, str]:
    """Non-generic parameters and locals of one Ghidra function -> ``VAR_n``."""
    head, _, body = code.partition("{")
    declarations = head.partition("(")[2].rpartition(")")[0].split(",")
    for line in body.lstrip("\r\n").split("\n"):  # Ghidra ends the declaration block with a blank line
        if not _DECLARATION_RE.fullmatch(line.strip()):
            break
        declarations.append(line.strip()[:-1])
    names: dict[str, str] = {}
    for part in declarations:
        name = _declared(part)
        if name and not name.startswith("_") and not _GENERIC_LOCAL_RE.match(name) and name not in names:
            names[name] = f"VAR_{len(names) + 1}"
    return names


def anonymize_functions(functions: list[FunctionInfo], known: list[FunctionInfo] | None = None,
                        symbols: dict[str, dict[str, str]] | None = None) -> list[FunctionInfo]:
    """Copies of ``functions`` with author-chosen names replaced; offsets and literals are unchanged.

    ``symbols``: per container member (``""`` = main file), name -> replacement from Ghidra.
    ``known``: all functions; their names are used only for members without ``symbols`` (older states).
    """
    maps = {member: {name: new for name, new in names.items() if is_author_name(name)}
            for member, names in (symbols or {}).items()}
    for fn in [*(known or []), *functions]:
        member, address = _split_member(fn.offset)
        name = _split_member(fn.name)[1]
        if (member in (symbols or {}) or fn.is_library or "::" in (fn.name or "")
                or not is_author_name(name)):
            continue
        try:
            maps.setdefault(member, {})[name] = f"FUN_{int(address, 16):08x}"
        except ValueError:
            continue

    out = []
    for fn in functions:
        if "::" in (fn.name or ""):  # .NET
            out.append(fn)
            continue
        try:
            member, _ = _split_member(fn.offset)
            prefix, name = _split_member(fn.name)
            mapping = maps.get(member, {})
            # In stripped functions Ghidra names locals after API prototypes (hModule, lpBuffer): useful.
            named = name in mapping or name in (symbols or {}).get(member, {})
            local = _local_names(fn.c_code or "") if named else {}
            code = _rewrite(fn.c_code or "", {**mapping, **local})
            new_name = mapping.get(name, name)
            out.append(replace(fn, name=f"{prefix}!{new_name}" if prefix else new_name, c_code=code))
        except Exception as exc:  # noqa: BLE001 - never lose a function because of its names
            logger.warning("[anonymize] %s left unchanged: %s", fn.offset, type(exc).__name__)
            out.append(fn)
    return out
